# Universal AI Sandbox 容器级隔离方案说明

## 三层纵深防御边界（严格区分，不可混为一谈）

1. **Node.js VM 隔离（语言域沙箱，进程内内存级）**
   * 由 `node:vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } })` 提供独立 JS 域，冻结内置原型并替换 `Function` / `AsyncFunction` / `GeneratorFunction` 构造器，阻断 `eval()` 与原型链构造器逃逸。
   * **局限**：若底层 V8/C++ 运行时存在漏洞，单靠 `node:vm` 无法隔离宿主机操作系统资源。

2. **Node.js Permission Model（运行时权限边界，第 1 层）**
   * 容器内与宿主直连测试均以 `--permission --allow-fs-read=<runner> --disallow-code-generation-from-strings --max-old-space-size=128` 启动 Node 进程，未授予 `fs.write`、`child_process`、`worker_threads`、`addons`、`net`。
   * **局限**：仍在同一内核进程权限与 cgroup/namespace 边界内。

3. **操作系统级容器隔离（Linux 内核域，第 2 层）**
   * **非 root 用户**：镜像内置 `USER 65532:65532`，CLI 显式传 `--user 65532:65532`。
   * **Capabilities & 特权阻断**：`--cap-drop=ALL --security-opt=no-new-privileges`，严禁 `--privileged`。
   * **Seccomp 系统调用过滤**：`deploy/sandbox/seccomp-profile.json` 默认拒绝（`SCMP_ACT_ERRNO`），内核层阻断 `socket` / `connect` / `bind` / `unshare` / `setns` / `mount` / `ptrace` / `bpf` / `kexec_load` 等危险系统调用，并禁止带 `CLONE_NEW*` 命名空间标志的 `clone`/`clone3`。
   * **cgroups v2 资源硬上限**：`--cpus=0.5`、`--memory=128m --memory-swap=128m`（禁止 swap 逃逸）、`--pids-limit=32`、`--ulimit nofile=64:64 --ulimit fsize=0:0`。
   * **只读文件系统与网络零出口**：`--read-only` 根文件系统、无任何宿主机目录挂载（`stdin` 传参运行不可变 `/opt/sandbox/runner.cjs`）、`--network=none`。
   * **Fail-Closed 策略**：`NODE_ENV=production`（默认）或 `SANDBOX_RUNTIME=docker` 下，若 Docker Daemon、镜像或 `seccomp-profile.json` 不可用，立即返回 `SANDBOX_DOCKER_UNAVAILABLE` 并拒绝回退宿主机直接执行。

## 本地构建与实测命令

```bash
docker build -t universal-ai-sandbox:latest deploy/sandbox
SANDBOX_RUNTIME=docker SANDBOX_DOCKER_IMAGE=universal-ai-sandbox:latest npm run test:sandbox:docker
```
