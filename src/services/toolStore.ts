import type { ExternalToolConfig } from "../types/universal";

const TOOLS_KEY = "universal_ai_external_tools_v1";

export const PUBLIC_API_PRESETS: Array<Omit<ExternalToolConfig, "id" | "enabled">> = [
  {
    name: "Open-Meteo 实时天气",
    description: "免密钥公开气象 API，传入 latitude 与 longitude 查询当前天气与预报。",
    url: "https://api.open-meteo.com/v1/forecast?latitude=31.23&longitude=121.47&current_weather=true",
    method: "GET",
  },
  {
    name: "GitHub 仓库信息",
    description: "免密钥查询公开 GitHub 仓库元数据（如 star、fork、语言、更新时间）。",
    url: "https://api.github.com/repos/google/genai-js",
    method: "GET",
  },
  {
    name: "Wikipedia 中文词条摘要",
    description: "查询维基百科中文 REST 接口返回词条简介。",
    url: "https://zh.wikipedia.org/api/rest_v1/page/summary/%E4%BA%BA%E5%B7%A5%E6%99%BA%E8%83%BD",
    method: "GET",
  },
];

export function loadExternalTools(): ExternalToolConfig[] {
  try {
    const raw = localStorage.getItem(TOOLS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveExternalTools(tools: ExternalToolConfig[]): void {
  localStorage.setItem(TOOLS_KEY, JSON.stringify(tools.slice(0, 20)));
}
