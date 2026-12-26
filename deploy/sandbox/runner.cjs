"use strict";

const __vm = require("node:vm");
const { isPromise: __isPromise } = require("node:util").types;
const __stdoutWrite = process.stdout.write.bind(process.stdout);
const __stderrWrite = process.stderr.write.bind(process.stderr);
const __hostPromiseThen = Promise.prototype.then;
const __defer = setImmediate;
const __stdin = process.stdin;

const MAX_CODE_LENGTH = 16000;
const MAX_STDIN_BYTES = 64 * 1024;
const EXECUTION_TIMEOUT_MS = 3000;

try {
  Object.defineProperty(process, "getBuiltinModule", {
    value: undefined,
    writable: false,
    configurable: false,
  });
} catch {}
try {
  Object.defineProperty(process, "dlopen", {
    value: undefined,
    writable: false,
    configurable: false,
  });
} catch {}

// Scrub Node globals from the outer runner before reading/executing user code
globalThis.process = undefined;
globalThis.require = undefined;
globalThis.module = undefined;
globalThis.exports = undefined;
globalThis.Buffer = undefined;
globalThis.fetch = undefined;
globalThis.WebAssembly = undefined;
globalThis.setTimeout = undefined;
globalThis.setInterval = undefined;
globalThis.setImmediate = undefined;
globalThis.clearTimeout = undefined;
globalThis.clearInterval = undefined;
globalThis.clearImmediate = undefined;
globalThis.queueMicrotask = undefined;
globalThis.global = undefined;

function readStdinPayload(onDone) {
  const chunks = [];
  let totalBytes = 0;
  let settled = false;

  const finish = (err, rawText) => {
    if (settled) return;
    settled = true;
    onDone(err, rawText);
  };

  __stdin.on("data", (chunk) => {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf-8") : chunk;
    totalBytes += buf.byteLength;
    if (totalBytes > MAX_STDIN_BYTES) {
      try {
        __stdin.destroy();
      } catch {}
      finish(new Error("沙箱输入载荷超出最大字节限制。"));
      return;
    }
    chunks.push(buf);
  });

  __stdin.on("error", (err) => {
    finish(err instanceof Error ? err : new Error(String(err)));
  });

  __stdin.on("end", () => {
    try {
      const merged = chunks.length > 0 ? chunks.join("") : "";
      // Handle Buffer chunks safely via Array/map when Buffer global is undefined
      let text = "";
      if (chunks.length > 0) {
        text = chunks.map((c) => (typeof c === "string" ? c : c.toString("utf-8"))).join("");
      }
      void merged;
      finish(null, text);
    } catch (err) {
      finish(err instanceof Error ? err : new Error(String(err)));
    }
  });

  __stdin.resume();
}

function runUserCode(userCode, timeoutMs) {
  // Zero host functions or host objects are injected into __sandboxEnv.
  const __sandboxEnv = Object.create(null);

  const __ctx = __vm.createContext(__sandboxEnv, {
    name: "universal-ai-sandbox",
    codeGeneration: { strings: false, wasm: false },
  });

  // Bootstrap pure VM-realm console (data-only channel) and freeze prototypes inside the VM.
  // Returned helper handle stays strictly private in the host runner closure (never on globalThis).
  const __vmBootstrap = __vm.runInContext(
    `
    "use strict";
    (function() {
      const _defineProperty = Object.defineProperty;
      const _freeze = Object.freeze;
      const _getProto = Object.getPrototypeOf;
      const _objToString = Object.prototype.toString;
      const _jsonStringify = JSON.stringify;
      const _arrPush = Array.prototype.push;
      const _arrMap = Array.prototype.map;
      const _arrJoin = Array.prototype.join;
      const _str = String;
      const _logs = [];

      const _formatOne = (a) => {
        if (a === undefined) return "undefined";
        if (a === null) return "null";
        if (typeof a === "string") return a;
        try {
          const s = _jsonStringify(a, null, 2);
          return s === undefined ? _str(a) : s;
        } catch {
          try { return _objToString.call(a); } catch { return "[Unserializable]"; }
        }
      };

      const _pushLog = (prefix, args) => {
        if (_logs.length >= 80) return;
        let formatted = "";
        try {
          formatted = _arrJoin.call(_arrMap.call(args, _formatOne), " ");
        } catch {
          formatted = "[Log serialization error]";
        }
        _arrPush.call(_logs, prefix + formatted);
      };

      const _console = _freeze({
        log: function() { _pushLog("", arguments); },
        info: function() { _pushLog("[INFO] ", arguments); },
        warn: function() { _pushLog("[WARN] ", arguments); },
        error: function() { _pushLog("[ERROR] ", arguments); },
      });

      _defineProperty(globalThis, "console", {
        value: _console,
        writable: false,
        configurable: false,
        enumerable: true,
      });
      _defineProperty(globalThis, "globalThis", {
        value: globalThis,
        writable: false,
        configurable: false,
        enumerable: false,
      });

      const _nativeFunctionProto = Function.prototype;
      const _blockedFn = function() {
        throw new Error("Dynamic code generation via Function constructor is disabled in sandbox.");
      };
      try {
        _defineProperty(_blockedFn, "prototype", {
          value: _nativeFunctionProto,
          writable: false,
          configurable: false,
          enumerable: false,
        });
      } catch {}
      _freeze(_blockedFn);

      try {
        const _asyncFnProto = _getProto(async function() {});
        if (_asyncFnProto) {
          _defineProperty(_asyncFnProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
          _freeze(_asyncFnProto);
        }
        const _genFnProto = _getProto(function*() {});
        if (_genFnProto) {
          _defineProperty(_genFnProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
          _freeze(_genFnProto);
        }
        const _asyncGenFnProto = _getProto(async function*() {});
        if (_asyncGenFnProto) {
          _defineProperty(_asyncGenFnProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
          _freeze(_asyncGenFnProto);
        }
        _defineProperty(_nativeFunctionProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
      } catch {}

      _defineProperty(globalThis, "Function", { value: _blockedFn, writable: false, configurable: false });

      try { _freeze(Object.prototype); } catch {}
      try { _freeze(Array.prototype); } catch {}
      try { _freeze(String.prototype); } catch {}
      try { _freeze(Number.prototype); } catch {}
      try { _freeze(Boolean.prototype); } catch {}
      try { _freeze(_nativeFunctionProto); } catch {}
      try { _freeze(Promise.prototype); } catch {}
      try { _freeze(Promise); } catch {}
      try { _freeze(RegExp.prototype); } catch {}
      try { _freeze(Date.prototype); } catch {}
      try { _freeze(Map.prototype); } catch {}
      try { _freeze(Set.prototype); } catch {}
      try { _freeze(JSON); } catch {}

      const _serializeValue = (res) => {
        if (res === undefined) return "";
        try {
          return typeof res === "string" ? res : (_jsonStringify(res, null, 2) ?? _str(res));
        } catch {
          try { return _str(res); } catch { return "[Unserializable]"; }
        }
      };

      const _extractError = (err) => {
        try {
          return err && err.message ? _str(err.message) : _str(err);
        } catch {
          return "Unknown sandbox error";
        }
      };

      return _freeze({
        serializeSuccess: (res) => _jsonStringify({
          success: true,
          stdout: _logs,
          returnValue: _serializeValue(res),
        }),
        serializeError: (err) => _jsonStringify({
          success: false,
          stdout: _logs,
          error: _extractError(err),
        }),
      });
    })()
  `,
    __ctx
  );

  const __wrappedScript = "(async function() {\n" + userCode + "\n})()";

  const __writeEnvelope = (ok, valOrErr) => {
    try {
      const raw = ok ? __vmBootstrap.serializeSuccess(valOrErr) : __vmBootstrap.serializeError(valOrErr);
      if (typeof raw === "string") {
        __stdoutWrite(raw);
        return;
      }
    } catch (serializeErr) {
      const fallbackMsg =
        serializeErr && serializeErr.message ? String(serializeErr.message) : String(serializeErr);
      __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: fallbackMsg }));
      return;
    }
    __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: "沙箱序列化输出无效。" }));
  };

  let __userScript;
  try {
    __userScript = new __vm.Script(__wrappedScript, { filename: "sandbox-user.js" });
  } catch (err) {
    const errMsg = err && err.message ? String(err.message) : String(err);
    if (err && err.name === "SyntaxError" && typeof err.stack === "string") {
      __stderrWrite(err.stack + "\n");
      __defer(() => {
        __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: errMsg }));
      });
    } else {
      __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: errMsg }));
    }
    return;
  }

  let __vmResult;
  try {
    __vmResult = __userScript.runInContext(__ctx, { timeout: timeoutMs, breakOnSigint: true });
    if (__isPromise(__vmResult)) {
      __hostPromiseThen.call(
        __vmResult,
        (res) => __writeEnvelope(true, res),
        (err) => __writeEnvelope(false, err)
      );
    } else {
      __writeEnvelope(true, __vmResult);
    }
  } catch (err) {
    __writeEnvelope(false, err);
  }
}

readStdinPayload((readErr, rawText) => {
  if (readErr) {
    __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: readErr.message }));
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText || "{}");
  } catch {
    __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: "沙箱输入 JSON 无效。" }));
    return;
  }

  const userCode = parsed && typeof parsed.code === "string" ? parsed.code : "";
  if (!userCode.trim()) {
    __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: "代码内容不能为空。" }));
    return;
  }
  if (userCode.length > MAX_CODE_LENGTH) {
    __stdoutWrite(
      JSON.stringify({
        success: false,
        stdout: [],
        error: `代码长度超出限制（最多 ${MAX_CODE_LENGTH} 字符）。`,
      })
    );
    return;
  }

  const timeoutMs =
    typeof parsed.timeoutMs === "number" &&
    Number.isFinite(parsed.timeoutMs) &&
    parsed.timeoutMs > 0 &&
    parsed.timeoutMs <= 10000
      ? Math.floor(parsed.timeoutMs)
      : EXECUTION_TIMEOUT_MS;

  runUserCode(userCode, timeoutMs);
});
