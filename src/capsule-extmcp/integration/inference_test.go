package integration_test

import (
	"cf-agentgateway-capsule/plugin"
	"cf-agentgateway-capsule/plugin/pluginfakes"
	mcpconfig "cf-mcp-config"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/action-state-group/capsule-emit/go/artifact"
	api "github.com/agentgateway/agentgateway/api"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc"
)

var _ = Describe("Inference tool proposal capsules", func() {
	It("links a gateway-observed proposal to an MCP attempt and outcome", func(ctx SpecContext) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		Expect(err).NotTo(HaveOccurred())
		producer, err := plugin.NewProducer(key)
		Expect(err).NotTo(HaveOccurred())
		repo := &pluginfakes.FakeRepository{}
		identity := plugin.Identity{Installation: "fixture", Instance: "instance-a", Org: "org-a", Space: "space-a"}
		repo.AuthenticateReturns(identity, nil)
		server := plugin.NewServer(repo, producer)
		server.EnableInferenceTools()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
		grpcServer := grpc.NewServer()
		api.RegisterExtMcpServer(grpcServer, server)
		extproc.RegisterExternalProcessorServer(grpcServer, plugin.NewInferenceProcessor(server, identity.Installation))
		go func() { _ = grpcServer.Serve(listener) }()
		DeferCleanup(grpcServer.Stop)

		const completion = `{"id":"chat-fixture","object":"chat.completion","created":1,"model":"fixture-model","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_echo","type":"function","function":{"name":"echo","arguments":"{\"text\":\"private fixture\"}"}},{"id":"call_invalid","type":"function","function":{"name":"echo","arguments":"[]"}}]}}]}`
		model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct{ Stream bool }
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set(mcpconfig.ToolProposalHeader, "upstream-supplied")
			if req.Stream {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, completion)
		}))
		DeferCleanup(model.Close)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(mcpconfig.ToolProposalHeader) != "" {
				http.Error(w, "reference leaked upstream", 400)
				return
			}
			var msg struct {
				ID     any
				Method string
			}
			_ = json.NewDecoder(r.Body).Decode(&msg)
			var result string
			switch msg.Method {
			case "initialize":
				result = `{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}`
			case "tools/list":
				result = `{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}`
			case "tools/call":
				result = `{"content":[{"type":"text","text":"ok"}]}`
			default:
				w.WriteHeader(202)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": json.RawMessage(result)})
		}))
		DeferCleanup(upstream.Close)

		free := func() int {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			Expect(err).NotTo(HaveOccurred())
			port := l.Addr().(*net.TCPAddr).Port
			Expect(l.Close()).To(Succeed())
			return port
		}
		port := free()
		policies := map[string]any{"apiKey": map[string]any{"mode": "strict", "keys": []any{map[string]any{"key": "fixture-api-key", "metadata": map[string]string{"cf.agentgateway-broker/installation": identity.Installation, "cf.agentgateway-broker/instance": identity.Instance, "cf.agentgateway-broker/org": identity.Org, "cf.agentgateway-broker/space": identity.Space}}}}}
		mcpconfig.ConfigureInferenceCapsulePolicies(policies)
		policy := policies["extProc"].(map[string]any)
		policy["conditional"].([]any)[0].(map[string]any)["host"] = listener.Addr().String()
		config := map[string]any{
			"config":   map[string]any{"adminAddr": fmt.Sprintf("127.0.0.1:%d", free()), "readinessAddr": fmt.Sprintf("127.0.0.1:%d", free()), "statsAddr": fmt.Sprintf("127.0.0.1:%d", free()), "session": map[string]string{"key": strings.Repeat("34", 32)}},
			"gateways": map[string]any{"inference": map[string]int{"port": port}},
			"llm": map[string]any{
				"gateways": []string{"inference"},
				"models":   []any{map[string]any{"name": "fixture-model", "provider": "openAI", "params": map[string]string{"baseUrl": model.URL + "/v1", "apiKey": "provider-key"}}},
				"policies": policies,
			},
			"mcp": map[string]any{
				"gateways": []string{"inference"},
				"targets":  []any{map[string]any{"name": "fixture", "mcp": map[string]string{"host": upstream.URL}, "policies": map[string]any{"requestHeaderModifier": map[string]any{"remove": []string{"authorization", mcpconfig.ToolProposalHeader}}}}},
				"policies": map[string]any{"mcpGuardrails": map[string]any{"processors": []any{map[string]any{
					"kind": "remote", "host": listener.Addr().String(), "failureMode": "failClosed", "methods": map[string]string{"tools/call": "full"},
					"metadata": map[string]string{"capsule_plan": "has(mcpGuardrails.capsule_plan) ? mcpGuardrails.capsule_plan : ''"}, "requestHeaders": map[string]any{"allowed": []string{"authorization", mcpconfig.ToolProposalHeader}},
				}}}},
			},
		}
		root, err := filepath.Abs("../../..")
		Expect(err).NotTo(HaveOccurred())
		work, err := os.MkdirTemp("", "inference-capsule-")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(os.RemoveAll, work)
		data, err := json.Marshal(config)
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile(filepath.Join(work, "config.json"), data, 0600)).To(Succeed())
		name := fmt.Sprintf("inference-capsule-%d", time.Now().UnixNano())
		cmd := exec.CommandContext(ctx, "docker", "run", "--pull=never", "--rm", "--name", name, "--network", "host", "-v", filepath.Join(root, "cf/dist/gateway")+":/gateway:ro", "-v", work+":/work:ro", "-e", "LD_LIBRARY_PATH=/gateway/lib", runtimeImage, "/gateway/bin/agentgateway", "-f", "/work/config.json")
		cmd.Stdout, cmd.Stderr = GinkgoWriter, GinkgoWriter
		Expect(cmd.Start()).To(Succeed())
		DeferCleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run(); _ = cmd.Wait() })
		Eventually(func() error {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			if err != nil {
				return err
			}
			return conn.Close()
		}).WithContext(ctx).WithTimeout(30 * time.Second).Should(Succeed())

		client := &http.Client{Timeout: 5 * time.Second}
		var session string
		post := func(path, body, reference string) (http.Header, string) {
			GinkgoHelper()
			r, err := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), strings.NewReader(body))
			Expect(err).NotTo(HaveOccurred())
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
			r.Header.Set("Authorization", "Bearer fixture-api-key")
			if session != "" {
				r.Header.Set("Mcp-Session-Id", session)
			}
			if reference != "" {
				r.Header.Set(mcpconfig.ToolProposalHeader, reference)
			}
			resp, err := client.Do(r)
			Expect(err).NotTo(HaveOccurred())
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.StatusCode).To(Equal(200), string(raw))
			return resp.Header, string(raw)
		}
		headers, body := post("/v1/chat/completions", `{"model":"fixture-model","messages":[{"role":"user","content":"private prompt"}]}`, "")
		Expect(body).To(ContainSubstring(`"id":"call_echo"`))
		Expect(repo.SaveCallCount()).To(Equal(1))
		_, proposal := repo.SaveArgsForCall(0)
		Expect(proposal.Identity).To(Equal(identity))
		Expect(proposal.ID).To(Equal(headers.Get(mcpconfig.ToolProposalHeader)))
		Expect(proposal.Inference.Calls).To(HaveLen(1))
		Expect(proposal.Inference.CallsTotal).To(Equal(2))
		Expect(string(proposal.Bytes)).NotTo(ContainSubstring("private"))
		Expect(string(proposal.Bytes)).NotTo(ContainSubstring(`"effect"`))
		var observed struct{ Gateway map[string]json.RawMessage }
		Expect(json.Unmarshal(proposal.Bytes, &observed)).To(Succeed())
		for _, key := range []string{"tool", "backends", "selected_identity", "service_account"} {
			Expect(observed.Gateway).NotTo(HaveKey(key))
		}
		headers, body = post("/v1/chat/completions", `{"model":"fixture-model","stream":true,"messages":[{"role":"user","content":"hi"}]}`, "")
		Expect(body).To(ContainSubstring("[DONE]"))
		Expect(headers.Get(mcpconfig.ToolProposalHeader)).To(BeEmpty())
		Expect(repo.SaveCallCount()).To(Equal(1))

		headers, _ = post("/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, "")
		session = headers.Get("Mcp-Session-Id")
		repo.GetStub = func(_ context.Context, id string) (plugin.Capsule, error) {
			for i := range repo.SaveCallCount() {
				_, record := repo.SaveArgsForCall(i)
				if record.ID == id {
					return record, nil
				}
			}
			return plugin.Capsule{}, fmt.Errorf("record not found")
		}
		_, body = post("/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"private fixture"}}}`, proposal.ID+":call_echo")
		Expect(body).To(ContainSubstring("ok"))
		Expect(repo.SaveCallCount()).To(Equal(3))
		_, dispatch := repo.SaveArgsForCall(1)
		_, outcome := repo.SaveArgsForCall(2)
		Expect(dispatch.Proposal).To(Equal(&plugin.ProposalLink{CapsuleID: proposal.ID, CallID: "call_echo", Match: "exact"}))
		var signedDispatch struct{ References []map[string]string }
		Expect(json.Unmarshal(dispatch.Bytes, &signedDispatch)).To(Succeed())
		Expect(signedDispatch.References).To(Equal([]map[string]string{{"type": "agent-action-capsule", "digest_alg": "SHA-256", "digest": proposal.ID}}))
		Expect(outcome.Parent).To(Equal(dispatch.ID))
		Expect(outcome.Phase).To(Equal("confirmed"))
		for _, record := range []plugin.Capsule{proposal, dispatch, outcome} {
			_, err := artifact.Verify(artifact.Record{CapsuleID: record.ID, Capsule: record.Bytes, ProducerEnvelope: record.Envelope}, []ed25519.PublicKey{pub})
			Expect(err).NotTo(HaveOccurred())
		}

		By("distinguishing modified arguments without implying that the proposal executed verbatim")
		_, body = post("/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"changed"}}}`, proposal.ID+":call_echo")
		Expect(body).To(ContainSubstring("ok"))
		_, changed := repo.SaveArgsForCall(3)
		Expect(changed.Proposal).To(Equal(&plugin.ProposalLink{CapsuleID: proposal.ID, CallID: "call_echo", Match: "different"}))

		By("refusing to attest a reference from another service instance")
		other := identity
		other.Instance = "instance-b"
		repo.AuthenticateReturns(other, nil)
		_, body = post("/mcp", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"private fixture"}}}`, proposal.ID+":call_echo")
		Expect(body).To(ContainSubstring("ok"))
		_, unrelated := repo.SaveArgsForCall(5)
		Expect(unrelated.Identity).To(Equal(other))
		Expect(unrelated.Proposal).To(BeNil())

		By("keeping response header sanitation active when the processor is unavailable")
		saved := repo.SaveCallCount()
		grpcServer.Stop()
		headers, body = post("/v1/chat/completions", `{"model":"fixture-model","messages":[{"role":"user","content":"hi"}]}`, "")
		Expect(body).To(ContainSubstring(`"id":"call_echo"`))
		Expect(headers.Values(mcpconfig.ToolProposalHeader)).To(BeEmpty())
		Expect(repo.SaveCallCount()).To(Equal(saved))
	}, NodeTimeout(90*time.Second))
})
