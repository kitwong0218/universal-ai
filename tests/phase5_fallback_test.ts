import assert from "node:assert/strict";
import http from "node:http";
import {
  buildFallbackChain,
  generateWithFallback,
  getModelCatalog,
  parseModelRef,
} from "../server/llmProvider.ts";
import { runOrchestrator } from "../server/agents/orchestrator.ts";
import { callExternalApi } from "../server/tools/externalApi.ts";

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => Promise<void> | void) {
  try {
    await fn();
    passed += 1;
    console.log(`[PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`[FAIL] ${name}`);
    console.error(err);
  }
}

function make429Error(message = "RESOURCE_EXHAUSTED: Quota exceeded"): Error {
  const err = new Error(message);
  (err as Error & { status?: number }).status = 429;
  return err;
}

function make503Error(message = "UNAVAILABLE: Service overloaded"): Error {
  const err = new Error(message);
  (err as Error & { status?: number }).status = 503;
  return err;
}

function make400Error(message = "INVALID_ARGUMENT: Bad parameter"): Error {
  const err = new Error(message);
  (err as Error & { status?: number }).status = 400;
  return err;
}

async function startMockServer(
  handler: (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void
): Promise<{ url: string; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString("utf-8");
    });
    req.on("end", () => handler(req, body, res));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}

async function main() {
  console.log("=== Universal AI Phase 5 多模型网关与 429 自动降级测试开始 ===");

  const prevEnv = {
    OLLAMA_BASE_URL: process.env.OLLAMA_BASE_URL,
    OLLAMA_DEFAULT_MODEL: process.env.OLLAMA_DEFAULT_MODEL,
    OPENAI_COMPAT_BASE_URL: process.env.OPENAI_COMPAT_BASE_URL,
    OPENAI_COMPAT_API_KEY: process.env.OPENAI_COMPAT_API_KEY,
    OPENAI_COMPAT_MODEL: process.env.OPENAI_COMPAT_MODEL,
  };

  let oaAuthHeaderSeen = "";
  let oaRequests = 0;
  const oaMock = await startMockServer((req, body, res) => {
    oaRequests += 1;
    oaAuthHeaderSeen = String(req.headers.authorization ?? "");
    const parsed = JSON.parse(body || "{}");
    if (parsed.messages?.[0]?.content?.includes("SIMULATE_OA_503")) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: { message: "OpenAI-compat overloaded" } }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        choices: [
          {
            message: {
              content: `OA_COMPAT_REPLY(${parsed.model})`,
            },
          },
        ],
      })
    );
  });

  let ollamaRequests = 0;
  const ollamaMock = await startMockServer((req, body, res) => {
    if (req.url === "/api/tags" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ models: [{ name: "qwen2.5:7b" }, { name: "llama3.2" }] }));
      return;
    }
    ollamaRequests += 1;
    const parsed = JSON.parse(body || "{}");
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        message: {
          content: `OLLAMA_REPLY(${parsed.model})`,
        },
      })
    );
  });

  process.env.OLLAMA_BASE_URL = ollamaMock.url;
  process.env.OLLAMA_DEFAULT_MODEL = "llama3.2";
  process.env.OPENAI_COMPAT_BASE_URL = `${oaMock.url}/v1`;
  process.env.OPENAI_COMPAT_API_KEY = "sk-test-secret-never-leak";
  process.env.OPENAI_COMPAT_MODEL = "gpt-4o-mini";

  try {
    await test("1. 默认降级链顺序：主选 Gemini -> Flash-Lite -> OpenAI 兼容 -> 本地 Ollama", () => {
      const { chain } = buildFallbackChain("gemini-helium", {
        enabled: true,
        order: ["gemini-3.5-flash-lite", "openai_compat", "ollama"],
      });
      assert.deepEqual(
        chain.map((c) => c.id),
        ["gemini-helium", "gemini-3.5-flash-lite", "openai:gpt-4o-mini", "ollama:llama3.2"]
      );
    });

    await test("2. 模拟主模型 gemini-helium 返回 429 后自动切换至 gemini-3.5-flash-lite", async () => {
      const calls: string[] = [];
      const res = await generateWithFallback({
        model: "gemini-helium",
        input: "你好",
        geminiClientOverride: {
          interactions: {
            create: async (payload: any) => {
              calls.push(payload.model);
              if (payload.model === "gemini-helium") {
                throw make429Error();
              }
              return {
                output_text: "来自 Flash-Lite 的回复",
                steps: [{ type: "model_output", content: [{ type: "text", text: "来自 Flash-Lite 的回复" }] }],
              };
            },
          },
        },
      });
      assert.deepEqual(calls, ["gemini-helium", "gemini-3.5-flash-lite"]);
      assert.equal(res.usedModel, "gemini-3.5-flash-lite");
      assert.equal(res.requestedModel, "gemini-helium");
      assert.equal(res.fallbackUsed, true);
      assert.ok(res.fallbackReason?.includes("429"));
      assert.equal(res.interaction.output_text, "来自 Flash-Lite 的回复");
    });

    await test("3. Gemini 全返回 429 时自动切换至 OpenAI 兼容接口（实测本地 HTTP 端点）", async () => {
      oaRequests = 0;
      const calls: string[] = [];
      const res = await generateWithFallback({
        model: "gemini-helium",
        input: "请解释自动故障转移",
        geminiClientOverride: {
          interactions: {
            create: async (payload: any) => {
              calls.push(payload.model);
              throw make429Error();
            },
          },
        },
      });
      assert.deepEqual(calls, ["gemini-helium", "gemini-3.5-flash-lite"]);
      assert.equal(oaRequests, 1);
      assert.equal(oaAuthHeaderSeen, "Bearer sk-test-secret-never-leak");
      assert.equal(res.usedModel, "openai:gpt-4o-mini");
      assert.equal(res.fallbackUsed, true);
      assert.equal(res.interaction.output_text, "OA_COMPAT_REPLY(gpt-4o-mini)");
    });

    await test("4. Gemini 429 且 OpenAI 兼容 503 时顺延切换至本地 Ollama（实测 /api/chat）", async () => {
      ollamaRequests = 0;
      const res = await generateWithFallback({
        model: "gemini-helium",
        system_instruction: "SIMULATE_OA_503",
        input: "离线兜底验证",
        geminiClientOverride: {
          interactions: {
            create: async () => {
              throw make429Error();
            },
          },
        },
      });
      assert.equal(ollamaRequests, 1);
      assert.equal(res.usedModel, "ollama:llama3.2");
      assert.equal(res.usedProvider, "ollama");
      assert.equal(res.fallbackUsed, true);
      assert.equal(res.interaction.output_text, "OLLAMA_REPLY(llama3.2)");
    });

    await test("5. 自定义备用顺序（Ollama 优先于 Flash-Lite）严格生效", async () => {
      ollamaRequests = 0;
      const calls: string[] = [];
      const res = await generateWithFallback({
        model: "gemini-helium",
        fallbackConfig: { enabled: true, order: ["ollama", "gemini-3.5-flash-lite"] },
        input: "测试自定义顺序",
        geminiClientOverride: {
          interactions: {
            create: async (payload: any) => {
              calls.push(payload.model);
              throw make429Error();
            },
          },
        },
      });
      assert.deepEqual(calls, ["gemini-helium"]);
      assert.equal(ollamaRequests, 1);
      assert.equal(res.usedModel, "ollama:llama3.2");
    });

    await test("6. 关闭自动降级开关时，429 直接抛出不切换备用模型", async () => {
      const calls: string[] = [];
      await assert.rejects(
        () =>
          generateWithFallback({
            model: "gemini-helium",
            fallbackConfig: { enabled: false, order: ["gemini-3.5-flash-lite", "ollama"] },
            input: "不降级",
            geminiClientOverride: {
              interactions: {
                create: async (payload: any) => {
                  calls.push(payload.model);
                  throw make429Error();
                },
              },
            },
          }),
        /RESOURCE_EXHAUSTED/
      );
      assert.deepEqual(calls, ["gemini-helium"]);
    });

    await test("7. 用户 AbortSignal 取消时绝不触发备用模型切换", async () => {
      ollamaRequests = 0;
      const controller = new AbortController();
      const calls: string[] = [];
      await assert.rejects(
        () =>
          generateWithFallback({
            model: "gemini-helium",
            input: "测试取消信号",
            signal: controller.signal,
            geminiClientOverride: {
              interactions: {
                create: async (payload: any) => {
                  calls.push(payload.model);
                  controller.abort();
                  const err = new Error("Aborted by user");
                  err.name = "AbortError";
                  throw err;
                },
              },
            },
          }),
        (e: any) => e && e.name === "AbortError"
      );
      assert.deepEqual(calls, ["gemini-helium"]);
      assert.equal(ollamaRequests, 0);
    });

    await test("8. 参数错误（400 INVALID_ARGUMENT）不触发降级切换", async () => {
      const calls: string[] = [];
      await assert.rejects(
        () =>
          generateWithFallback({
            model: "gemini-helium",
            input: "bad",
            geminiClientOverride: {
              interactions: {
                create: async (payload: any) => {
                  calls.push(payload.model);
                  throw make400Error();
                },
              },
            },
          }),
        /INVALID_ARGUMENT/
      );
      assert.deepEqual(calls, ["gemini-helium"]);
    });

    await test("9. runOrchestrator 完整链路在 429 后返回 usedModel、fallbackReason 与切换轨迹", async () => {
      const result = await runOrchestrator({
        prompt: "帮我总结降级机制",
        agentId: "orchestrator",
        model: "gemini-helium",
        toolToggles: { search: false, codeExecution: false, memory: false, externalApis: false },
        geminiClientOverride: {
          interactions: {
            create: async (payload: any) => {
              if (payload.model === "gemini-helium") {
                throw make429Error();
              }
              return {
                output_text: "降级链路运行正常",
                steps: [{ type: "model_output", content: [{ type: "text", text: "降级链路运行正常" }] }],
              };
            },
          },
        },
      });
      assert.equal(result.usedModel, "gemini-3.5-flash-lite");
      assert.equal(result.requestedModel, "gemini-helium");
      assert.equal(result.fallbackUsed, true);
      assert.ok(result.fallbackReason?.includes("429"));
      assert.ok(result.trace.some((t) => t.label.includes("自动降级")));
      assert.equal(result.reply, "降级链路运行正常");
    });

    await test("10. 非法模型标签（路径穿越/注入字符）被安全净化回退", () => {
      const badOllama = parseModelRef("ollama:../../etc/passwd");
      assert.equal(badOllama.id, "ollama:llama3.2");
      const badOpenAi = parseModelRef("openai:gpt;rm -rf /");
      assert.equal(badOpenAi.id, "openai:gpt-4o-mini");
    });

    await test("11. 安全隔离：getModelCatalog 绝不泄露 API Key，且 externalApi.ts 仍拦截 127.0.0.1:11434", async () => {
      const catalog = await getModelCatalog();
      assert.equal(catalog.ollama.reachable, true);
      assert.deepEqual(catalog.ollama.models, ["qwen2.5:7b", "llama3.2"]);
      assert.equal(catalog.openaiCompat.configured, true);
      assert.ok(!JSON.stringify(catalog).includes("sk-test-secret-never-leak"));

      const ssrfBlocked = await callExternalApi({
        url: "http://127.0.0.1:11434/api/tags",
        method: "GET",
      });
      assert.equal(ssrfBlocked.ok, false);
      assert.ok(ssrfBlocked.error && ssrfBlocked.error.length > 0);
    });

    await test("12. 503 服务暂不可用也支持按降级链平滑切换", async () => {
      const res = await generateWithFallback({
        model: "gemini-helium",
        input: "测试 503",
        geminiClientOverride: {
          interactions: {
            create: async (payload: any) => {
              if (payload.model === "gemini-helium") throw make503Error();
              return { output_text: "503 降级成功", steps: [] };
            },
          },
        },
      });
      assert.equal(res.usedModel, "gemini-3.5-flash-lite");
      assert.equal(res.fallbackUsed, true);
      assert.ok(res.fallbackReason?.includes("503"));
    });
  } finally {
    await oaMock.close();
    await ollamaMock.close();
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }

  console.log(`=== Phase 5 多模型网关与自动降级测试完成: 共 ${passed + failed} 项，通过 ${passed} 项，失败 ${failed} 项 ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
