export type ExternalToolMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
export type ToolSideEffect = "read" | "write";

export interface ExternalToolConfig {
  id: string;
  name: string;
  description: string;
  url: string;
  method: ExternalToolMethod;
  enabled: boolean;
  headers?: Record<string, string>;
  sideEffect?: ToolSideEffect;
  allowAutoRetry?: boolean;
}

export interface ExternalToolPolicy {
  method: ExternalToolMethod;
  sideEffect: ToolSideEffect;
  allowAutoRetry: boolean;
}

const WRITE_HTTP_METHODS = new Set<ExternalToolMethod>(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Resolves external tool side-effect and retry policy strictly on the server.
 * Write HTTP methods (POST/PUT/PATCH/DELETE) ALWAYS enforce sideEffect="write"
 * and allowAutoRetry=false regardless of model or untrusted config fields.
 */
export function resolveExternalToolPolicy(config: {
  method?: string;
  sideEffect?: ToolSideEffect;
  allowAutoRetry?: boolean;
}): ExternalToolPolicy {
  const upper = typeof config.method === "string" ? config.method.toUpperCase() : "GET";
  const method: ExternalToolMethod =
    upper === "POST" || upper === "PUT" || upper === "PATCH" || upper === "DELETE" ? upper : "GET";

  if (WRITE_HTTP_METHODS.has(method) || config.sideEffect === "write") {
    return {
      method,
      sideEffect: "write",
      allowAutoRetry: false,
    };
  }

  return {
    method,
    sideEffect: "read",
    allowAutoRetry: config.allowAutoRetry !== false,
  };
}

export interface GeminiFunctionTool {
  type: "function";
  name: string;
  description: string;
  parameters: {
    type: "object";
    properties: Record<string, unknown>;
    required?: string[];
  };
}

export type GeminiToolSpec =
  | { type: "google_search" }
  | { type: "url_context" }
  | GeminiFunctionTool;

export function sanitizeToolFunctionName(id: string): string {
  const cleaned = id.replace(/[^a-zA-Z0-9_]/g, "_").slice(0, 48);
  return `ext_api_${cleaned || "tool"}`;
}

export function buildBuiltinTools(options: {
  enableSearch: boolean;
  enableCodeExecution: boolean;
  enableMemoryTools: boolean;
  enableWorkspace?: boolean;
  enableWebReader?: boolean;
  enableScheduler?: boolean;
  enableEvolution?: boolean;
  enableDesktop?: boolean;
  externalTools?: ExternalToolConfig[];
}): {
  tools: GeminiToolSpec[];
  externalToolMap: Map<string, ExternalToolConfig>;
} {
  const tools: GeminiToolSpec[] = [];
  const externalToolMap = new Map<string, ExternalToolConfig>();

  if (options.enableSearch) {
    tools.push({ type: "google_search" });
    tools.push({ type: "url_context" });
  }

  if (options.enableCodeExecution) {
    tools.push({
      type: "function",
      name: "execute_javascript",
      description:
        "在服务端隔离的 JavaScript 沙箱中真实执行代码（支持数学计算、算法验证、JSON/CSV 数据处理）。" +
        "禁止使用 require/import/fetch/fs/process。请通过 console.log 输出或 return 返回最终结果。",
      parameters: {
        type: "object",
        properties: {
          code: {
            type: "string",
            description: "需要执行的 JavaScript 代码片段（ES2022，支持 return 返回结果）。",
          },
          purpose: {
            type: "string",
            description: "简短说明本次代码执行的目的（中文）。",
          },
        },
        required: ["code", "purpose"],
      },
    });
  }

  if (options.enableMemoryTools) {
    tools.push({
      type: "function",
      name: "search_long_term_memory",
      description: "在用户已明确授权的长期记忆库中按关键词检索知识、项目资料或任务进度。",
      parameters: {
        type: "object",
        properties: {
          query: {
            type: "string",
            description: "检索关键词或主题。",
          },
          category: {
            type: "string",
            description: "可选类别过滤：knowledge | project | progress | all",
          },
        },
        required: ["query"],
      },
    });

    tools.push({
      type: "function",
      name: "propose_memory_save",
      description:
        "向用户提议保存一条新的长期记忆（知识、项目资料或任务进度）。" +
        "系统不会擅自写入，必须由用户在界面中点击确认授权后才会持久化保存。",
      parameters: {
        type: "object",
        properties: {
          title: {
            type: "string",
            description: "记忆标题（简明清晰）。",
          },
          category: {
            type: "string",
            description: "记忆类别：knowledge（知识）| project（项目资料）| progress（任务进度）",
          },
          content: {
            type: "string",
            description: "记忆正文内容。",
          },
          tags: {
            type: "array",
            items: { type: "string" },
            description: "关联标签（1-4 个简短词语）。",
          },
          reason: {
            type: "string",
            description: "为何建议保存这条记忆。",
          },
        },
        required: ["title", "category", "content", "reason"],
      },
    });
  }

  const enabledExternals = (options.externalTools ?? []).filter((t) => t.enabled && t.url);
  for (const ext of enabledExternals.slice(0, 8)) {
    const policy = resolveExternalToolPolicy(ext);
    const fnName = sanitizeToolFunctionName(ext.id);
    externalToolMap.set(fnName, {
      ...ext,
      method: policy.method,
      sideEffect: policy.sideEffect,
      allowAutoRetry: policy.allowAutoRetry,
    });
    const sideEffectLabel = policy.sideEffect === "write" ? "[写操作·幂等保护]" : "[只读检索]";
    tools.push({
      type: "function",
      name: fnName,
      description: `${sideEffectLabel} 调用用户配置的外部 API「${ext.name}」(${policy.method})：${ext.description || ext.url}`,
      parameters: {
        type: "object",
        properties: {
          queryParams: {
            type: "object",
            description: "GET 请求可选的查询参数键值对。",
          },
          jsonBody: {
            type: "object",
            description: "写操作请求可选的 JSON 请求体。",
          },
          reason: {
            type: "string",
            description: "调用此 API 的简要说明。",
          },
        },
      },
    });
  }

  if (options.enableWorkspace) {
    tools.push(
      {
        type: "function",
        name: "list_workspace_files",
        description: "列出受控专属工作区（./workspace）内指定子目录的文件和文件夹，严禁越界访问。",
        parameters: {
          type: "object",
          properties: {
            subPath: {
              type: "string",
              description: "相对于 ./workspace 的目录路径，默认为 '.'。",
            },
          },
        },
      },
      {
        type: "function",
        name: "read_workspace_file",
        description: "读取受控专属工作区（./workspace）内指定文本文件的内容（单文件上限 128KB）。",
        parameters: {
          type: "object",
          properties: {
            relativePath: {
              type: "string",
              description: "相对于 ./workspace 的文件路径，例如 notes/todo.md。",
            },
          },
          required: ["relativePath"],
        },
      },
      {
        type: "function",
        name: "write_workspace_file",
        description:
          "向受控专属工作区（./workspace）写入文本文件。若目标文件已存在（覆盖操作），系统会触发管理员二次确认锁。",
        parameters: {
          type: "object",
          properties: {
            relativePath: {
              type: "string",
              description: "相对于 ./workspace 的文件路径。",
            },
            content: {
              type: "string",
              description: "要写入的 UTF-8 文本内容（上限 512KB）。",
            },
          },
          required: ["relativePath", "content"],
        },
      },
      {
        type: "function",
        name: "delete_workspace_file",
        description:
          "删除受控专属工作区（./workspace）内的单个文件。该操作始终触发管理员二次确认锁。",
        parameters: {
          type: "object",
          properties: {
            relativePath: {
              type: "string",
              description: "相对于 ./workspace 的待删除文件路径。",
            },
          },
          required: ["relativePath"],
        },
      }
    );
  }

  if (options.enableWebReader) {
    tools.push(
      {
        type: "function",
        name: "read_webpage_article",
        description:
          "通过安全 SSRF 防护网络客户端抓取公网网页，并自动剥离脚本/导航/广告等噪音，提取干净的长文正文。",
        parameters: {
          type: "object",
          properties: {
            url: {
              type: "string",
              description: "目标公网 HTTP/HTTPS 网页地址。",
            },
            maxChars: {
              type: "number",
              description: "最大提取字符数（默认 12000，最高 20000）。",
            },
          },
          required: ["url"],
        },
      },
      {
        type: "function",
        name: "scan_earning_opportunities",
        description:
          "执行分阶段 RM 0 零启动资金赚钱机会自动发现流水线（1.公开数据源采集 -> 2.链接可达性与马来西亚资格验证 -> 3.RM 0 风险与诈骗过滤 -> 4.净收益/时薪排名）。绝不自动付款、签约或注册账号。",
        parameters: {
          type: "object",
          properties: {
            query: {
              type: "string",
              description: "可选检索关键词，例如 automation、typescript、data、remote。",
            },
            verifyLiveUrls: {
              type: "boolean",
              description: "是否实时探测候选链接 HTTP 可访问性与过期状态（默认 true）。",
            },
          },
        },
      },
      {
        type: "function",
        name: "verify_opportunity_source",
        description:
          "独立验证单个赚钱机会来源链接的 HTTP 可达性、有效状态与马来西亚参与资格（阶段 2 可信度校验）。",
        parameters: {
          type: "object",
          properties: {
            sourceUrl: {
              type: "string",
              description: "待核验的公网 HTTP/HTTPS 机会链接。",
            },
            title: {
              type: "string",
              description: "机会标题上下文。",
            },
          },
          required: ["sourceUrl"],
        },
      }
    );
  }

  if (options.enableScheduler) {
    tools.push(
      {
        type: "function",
        name: "create_scheduled_task",
        description:
          "创建本地持久化的主动定时巡检任务（重启不丢失）。到期后自动执行并在 WhatsApp 已连接时主动推送结果给管理员。",
        parameters: {
          type: "object",
          properties: {
            name: {
              type: "string",
              description: "定时任务名称，例如：每日科技早报巡检。",
            },
            prompt: {
              type: "string",
              description: "到期时发送给主协调 Agent 执行的完整指令。",
            },
            intervalMinutes: {
              type: "number",
              description: "按固定间隔（分钟，1-1440）执行。与 dailyTime 二选一。",
            },
            dailyTime: {
              type: "string",
              description: "按每日固定时间（24小时制 HH:MM，例如 09:00）执行。与 intervalMinutes 二选一。",
            },
          },
          required: ["name", "prompt"],
        },
      },
      {
        type: "function",
        name: "list_scheduled_tasks",
        description: "查看当前所有本地持久化的定时巡检任务及其执行状态。",
        parameters: {
          type: "object",
          properties: {},
        },
      },
      {
        type: "function",
        name: "delete_scheduled_task",
        description: "按任务 ID 删除一条定时巡检任务。",
        parameters: {
          type: "object",
          properties: {
            taskId: {
              type: "string",
              description: "定时任务 ID（如 sch_xxxxxxxxxx）。",
            },
          },
          required: ["taskId"],
        },
      }
    );
  }

  if (options.enableEvolution) {
    tools.push(
      {
        type: "function",
        name: "save_skill_playbook",
        description:
          "将验证成功的操作流程沉淀为动态技能手册（保存于 ./workspace/skills/<slug>/SKILL.md）。严禁用于修改核心源码。",
        parameters: {
          type: "object",
          properties: {
            slug: {
              type: "string",
              description: "技能标识（小写字母、数字、连字符或下划线）。",
            },
            title: {
              type: "string",
              description: "技能中文标题。",
            },
            description: {
              type: "string",
              description: "适用场景简述（用于后续任务自动检索）。",
            },
            instructions: {
              type: "string",
              description: "完整 Markdown 操作步骤与注意事项。",
            },
          },
          required: ["slug", "title", "instructions"],
        },
      },
      {
        type: "function",
        name: "record_lesson",
        description: "记录一次失败教训或避坑经验至 ./data/evolution_lessons.json，供后续任务自动检索避免重蹈覆辙。",
        parameters: {
          type: "object",
          properties: {
            title: {
              type: "string",
              description: "经验标题。",
            },
            lesson: {
              type: "string",
              description: "具体原因与今后应遵循的正确做法。",
            },
            tags: {
              type: "array",
              items: { type: "string" },
              description: "检索关键词标签。",
            },
          },
          required: ["title", "lesson"],
        },
      }
    );
  }

  if (options.enableDesktop) {
    tools.push(
      {
        type: "function",
        name: "open_browser_url",
        description: "使用系统默认浏览器打开经过 SSRF 安全校验的公网 HTTP/HTTPS 链接（保留现有登录态）。",
        parameters: {
          type: "object",
          properties: {
            url: {
              type: "string",
              description: "公网 HTTP/HTTPS 链接地址。",
            },
          },
          required: ["url"],
        },
      },
      {
        type: "function",
        name: "launch_whitelisted_app",
        description: "仅启动管理员在 ./data/allowed_apps.json 中显式配置的白名单本地应用，禁止执行任意命令。",
        parameters: {
          type: "object",
          properties: {
            appId: {
              type: "string",
              description: "白名单中的应用 ID。",
            },
          },
          required: ["appId"],
        },
      },
      {
        type: "function",
        name: "capture_desktop_screenshot",
        description: "截取当前桌面屏幕截图。在 WhatsApp 渠道中会自动将截图回传给管理员。",
        parameters: {
          type: "object",
          properties: {
            reason: {
              type: "string",
              description: "截屏目的简述。",
            },
          },
        },
      },
      {
        type: "function",
        name: "desktop_gui_action",
        description:
          "执行受控桌面鼠标/键盘操作（click/scroll/hotkey/type_text）。默认关闭（需 ENABLE_DESKTOP_GUI=true），且始终触发管理员二次确认锁。",
        parameters: {
          type: "object",
          properties: {
            action: {
              type: "string",
              description: "动作类型：click | scroll | hotkey | type_text",
            },
            x: { type: "number", description: "click 时的横坐标 (0-8000)。" },
            y: { type: "number", description: "click 时的纵坐标 (0-8000)。" },
            scrollDelta: { type: "number", description: "scroll 时的滚动格数（正向上，负向下）。" },
            keyCombo: { type: "string", description: "hotkey 时的快捷键，如 Ctrl+L 或 Return。" },
            text: { type: "string", description: "type_text 时要输入的文本。" },
          },
          required: ["action"],
        },
      }
    );
  }

  return { tools, externalToolMap };
}
