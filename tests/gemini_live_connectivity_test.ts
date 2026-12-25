import "dotenv/config";
import { DEFAULT_MODEL, getGeminiClient, isGeminiConfigured } from "../server/gemini.ts";
import { isGeminiTestMockEnabled } from "../server/testGeminiMock.ts";

/**
 * Standalone Real Gemini Service Connectivity Verification.
 *
 * Strictly isolated from CI mock-mode security regression tests.
 * NEVER uses UNIVERSAL_AI_MOCK_GEMINI or fake/mock responses as real connectivity.
 */
async function runLiveConnectivityCheck(): Promise<void> {
  console.log("=== Universal AI 真实 Gemini 服务独立连通性测试 ===\n");

  if (isGeminiTestMockEnabled()) {
    console.error(
      "❌ [FAIL] 检测到 UNIVERSAL_AI_MOCK_GEMINI=1：严禁使用 Mock 适配器冒充真实 Gemini 连接测试。请先取消该环境变量。"
    );
    process.exit(1);
  }

  if (!isGeminiConfigured()) {
    console.error(
      "❌ [FAIL] GEMINI_API_KEY 未配置：无法执行真实 Gemini 服务连通性测试（此为真实环境密钥缺失，非 Mock 伪造通过）。"
    );
    process.exit(1);
  }

  const startedAt = Date.now();
  try {
    const client = getGeminiClient();
    const interaction = await client.interactions.create({
      model: DEFAULT_MODEL,
      input: "Please reply concisely with the exact token LIVE_GEMINI_OK.",
      store: false,
    } as never);

    const outputText =
      typeof (interaction as { output_text?: unknown })?.output_text === "string"
        ? (interaction as { output_text: string }).output_text.trim()
        : "";
    const elapsed = Date.now() - startedAt;

    if (!outputText) {
      console.error(`❌ [FAIL] 真实 Gemini 服务返回空响应 (${elapsed}ms)。`);
      process.exit(1);
    }

    console.log(
      `✅ [PASS] 真实 Gemini (${DEFAULT_MODEL}) 连通性验证通过 (${elapsed}ms), reply="${outputText.slice(0, 80)}"`
    );
  } catch (err) {
    const elapsed = Date.now() - startedAt;
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`❌ [FAIL] 真实 Gemini 服务连接失败 (${elapsed}ms): ${msg}`);
    process.exit(1);
  }
}

runLiveConnectivityCheck();
