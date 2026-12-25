import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import {
  ALERT_COOLDOWN_MS,
  getSecurityAlertSnapshot,
  reportSecurityEvent,
  resetSecurityAlertStateForTests,
  setSecurityAlertPushHandler,
} from "../server/securityAlert.ts";
import { assertSafeExternalUrl } from "../server/security.ts";
import {
  cleanupOldBackups,
  createColdBackup,
  formatBackupStatusReply,
  listBackups,
  shouldRunDailyBackupNow,
} from "../server/backupManager.ts";
import {
  buildSpokenSummary,
  shouldReplyWithVoice,
  synthesizeVoiceReply,
} from "../server/tts.ts";
import {
  BOOT_GREETING_COOLDOWN_MS,
  buildBootGreetingMessage,
  shouldSendBootGreeting,
} from "../server/whatsappBot.ts";
import { loadWhatsAppState, saveWhatsAppState } from "../server/storage/localStore.ts";

let passed = 0;

async function test(name: string, fn: () => void | Promise<void>) {
  await fn();
  passed += 1;
  console.log(`  PASS  ${name}`);
}

async function main() {
  const prevDataDir = process.env.LOCAL_DATA_DIR;
  const prevWorkspaceDir = process.env.WORKSPACE_DIR;
  const prevBackupDir = process.env.BACKUP_DIR;
  const prevDisableTts = process.env.DISABLE_TTS;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "uai-phase8-"));
  const tmpData = path.join(tmpRoot, "data");
  const tmpWorkspace = path.join(tmpRoot, "workspace");
  const tmpBackups = path.join(tmpRoot, "backups");
  fs.mkdirSync(path.join(tmpData, "memories"), { recursive: true });
  fs.mkdirSync(path.join(tmpData, "whatsapp-auth"), { recursive: true });
  fs.mkdirSync(path.join(tmpWorkspace, "skills"), { recursive: true });
  fs.mkdirSync(tmpBackups, { recursive: true });

  process.env.LOCAL_DATA_DIR = tmpData;
  process.env.WORKSPACE_DIR = tmpWorkspace;
  process.env.BACKUP_DIR = tmpBackups;

  try {
    console.log("\n=== Phase 8: Lingxi Ultimate Experience Tests ===");

    await test("1. SecurityAlert enforces 10-min anti-flood cooldown and redacts secrets", async () => {
      resetSecurityAlertStateForTests();
      const pushed: string[] = [];
      setSecurityAlertPushHandler(async (text) => {
        pushed.push(text);
        return true;
      });

      const t0 = 1_700_000_000_000;
      const r1 = reportSecurityEvent({
        category: "csrf_403",
        detail: "非法 Origin cookie=supersecret123",
        now: t0,
      });
      assert.equal(r1.alertTriggered, true);
      assert.equal(r1.throttled, false);
      assert.equal(pushed.length, 1);
      assert.match(pushed[0], /安全防御简报/);
      assert.ok(!pushed[0].includes("supersecret123"), "secret must be redacted");
      assert.match(pushed[0], /\[REDACTED\]/);

      // Second & third hits inside 10 min window must be throttled
      const r2 = reportSecurityEvent({ category: "csrf_403", detail: "repeat 2", now: t0 + 30_000 });
      const r3 = reportSecurityEvent({ category: "csrf_403", detail: "repeat 3", now: t0 + 120_000 });
      assert.equal(r2.throttled, true);
      assert.equal(r3.throttled, true);
      assert.equal(pushed.length, 1);

      const snap = getSecurityAlertSnapshot();
      assert.equal(snap.csrf_403.totalCount, 3);
      assert.equal(snap.csrf_403.suppressedCount, 2);

      // After 10 min cooldown, next event triggers a fresh briefing
      const r4 = reportSecurityEvent({
        category: "csrf_403",
        detail: "after cooldown",
        now: t0 + ALERT_COOLDOWN_MS + 1000,
      });
      assert.equal(r4.alertTriggered, true);
      assert.equal(pushed.length, 2);

      // WhatsApp stranger requires >= 3 consecutive probes before alerting
      const s1 = reportSecurityEvent({ category: "whatsapp_stranger", detail: "probe 1", now: t0 });
      const s2 = reportSecurityEvent({ category: "whatsapp_stranger", detail: "probe 2", now: t0 + 1000 });
      assert.equal(s1.alertTriggered, false);
      assert.equal(s2.alertTriggered, false);
      const s3 = reportSecurityEvent({ category: "whatsapp_stranger", detail: "probe 3", now: t0 + 2000 });
      assert.equal(s3.alertTriggered, true);
      assert.equal(pushed.length, 3);
      assert.match(pushed[2], /陌生账号连续试探/);

      setSecurityAlertPushHandler(null);
    });

    await test("2. SSRF guard emits ssrf_probe event to securityAlert while still blocking request", async () => {
      resetSecurityAlertStateForTests();
      const pushed: string[] = [];
      setSecurityAlertPushHandler(async (text) => {
        pushed.push(text);
        return true;
      });
      await assert.rejects(() => assertSafeExternalUrl("http://127.0.0.1:3000/api/health"));
      assert.equal(pushed.length, 1);
      assert.match(pushed[0], /SSRF/);
      setSecurityAlertPushHandler(null);
    });

    await test("3. Cold backup bundles memories/config/lessons/skills, excludes whatsapp-auth, and rotates after 7 days", () => {
      fs.writeFileSync(
        path.join(tmpData, "memories", "verified_memories.json"),
        JSON.stringify([{ id: "m1", content: "主人喜欢简洁汇报" }]),
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmpData, "evolution_lessons.json"),
        JSON.stringify([{ id: "l1", title: "经验1" }]),
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmpData, "schedules.json"),
        JSON.stringify([{ id: "sch_1", name: "晨报" }]),
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmpWorkspace, "skills", "disk-check.md"),
        "# 磁盘巡检手册\n",
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmpData, "whatsapp-auth", "creds.json"),
        JSON.stringify({ secret: "DO_NOT_BACKUP" }),
        "utf8"
      );

      // Seed an expired 10-day-old backup and an unrelated file
      const now = new Date("2026-12-20T03:00:00Z");
      const oldBackupName = "lingxi-backup-2026-12-09-030000.json.gz";
      const oldBackupPath = path.join(tmpBackups, oldBackupName);
      fs.writeFileSync(oldBackupPath, Buffer.from("old"));
      const oldTime = new Date(now.getTime() - 10 * 24 * 60 * 60 * 1000);
      fs.utimesSync(oldBackupPath, oldTime, oldTime);

      const keepOtherPath = path.join(tmpBackups, "manual-keep.txt");
      fs.writeFileSync(keepOtherPath, "keep");
      fs.utimesSync(keepOtherPath, oldTime, oldTime);

      const res = createColdBackup({ now, retentionDays: 7 });
      assert.equal(res.ok, true);
      assert.equal(res.fileCount, 4);
      assert.equal(res.removedOldCount, 1);
      assert.equal(fs.existsSync(oldBackupPath), false);
      assert.equal(fs.existsSync(keepOtherPath), true);
      assert.equal(shouldRunDailyBackupNow(now), false);

      // Verify archive contents and SHA-256 checksums
      const rawJson = zlib.gunzipSync(fs.readFileSync(res.filePath)).toString("utf8");
      const bundle = JSON.parse(rawJson) as {
        entries: Array<{ archivePath: string; sha256: string; contentBase64: string }>;
      };
      const names = bundle.entries.map((e) => e.archivePath);
      assert.ok(names.includes("data/memories/verified_memories.json"));
      assert.ok(names.includes("data/evolution_lessons.json"));
      assert.ok(names.includes("data/schedules.json"));
      assert.ok(names.includes("workspace/skills/disk-check.md"));
      assert.ok(!names.some((n) => n.includes("whatsapp-auth")), "whatsapp-auth creds must be excluded");

      for (const entry of bundle.entries) {
        const buf = Buffer.from(entry.contentBase64, "base64");
        const digest = crypto.createHash("sha256").update(buf).digest("hex");
        assert.equal(digest, entry.sha256);
      }

      const reply = formatBackupStatusReply(res);
      assert.match(reply, /灵犀冷备份已完成/);
      assert.equal(listBackups().length, 1);
      assert.equal(cleanupOldBackups(7, now.getTime()), 0);
    });

    await test("4. TTS intent detection, Markdown stripping, and silent text degradation", async () => {
      assert.equal(shouldReplyWithVoice({ isVoiceInput: true, text: "" }), true);
      assert.equal(shouldReplyWithVoice({ isVoiceInput: false, text: "帮我查天气，用语音回复" }), true);
      assert.equal(shouldReplyWithVoice({ isVoiceInput: false, text: "把这条新闻读给我听" }), true);
      assert.equal(shouldReplyWithVoice({ isVoiceInput: false, text: "帮我整理代码" }), false);

      const spoken = buildSpokenSummary(
        "## 今日摘要\n已检查完成 **全部服务**，详见 https://example.com/report\n```js\nconsole.log(1)\n```"
      );
      assert.ok(!spoken.includes("https://"));
      assert.ok(!spoken.includes("console.log"));
      assert.ok(spoken.includes("今日摘要"));

      process.env.DISABLE_TTS = "true";
      const result = await synthesizeVoiceReply("你好，主人");
      assert.equal(result, null);
    });

    await test("5. Boot greeting cooldown (30 min) and WhatsApp state persistence", () => {
      const t0 = 1_700_000_000_000;
      assert.equal(shouldSendBootGreeting(null, t0), true);
      assert.equal(shouldSendBootGreeting(t0, t0 + 5 * 60_000), false);
      assert.equal(shouldSendBootGreeting(t0, t0 + BOOT_GREETING_COOLDOWN_MS + 1), true);

      const greeting = buildBootGreetingMessage(new Date("2026-12-20T09:00:00"));
      assert.match(greeting, /灵犀已上线报平安/);
      assert.match(greeting, /主力模型/);
      assert.match(greeting, /活跃定时任务/);

      saveWhatsAppState({
        currentModelId: "gemini-3.5-flash-lite",
        lastOwnerJid: "8613800000000@s.whatsapp.net",
        lastBootGreetingAt: t0,
        histories: {},
      });
      const loaded = loadWhatsAppState();
      assert.equal(loaded.lastBootGreetingAt, t0);
    });

    console.log(`\nALL ${passed} PHASE 8 LINGXI TESTS PASSED!\n`);
  } finally {
    if (prevDataDir === undefined) delete process.env.LOCAL_DATA_DIR;
    else process.env.LOCAL_DATA_DIR = prevDataDir;
    if (prevWorkspaceDir === undefined) delete process.env.WORKSPACE_DIR;
    else process.env.WORKSPACE_DIR = prevWorkspaceDir;
    if (prevBackupDir === undefined) delete process.env.BACKUP_DIR;
    else process.env.BACKUP_DIR = prevBackupDir;
    if (prevDisableTts === undefined) delete process.env.DISABLE_TTS;
    else process.env.DISABLE_TTS = prevDisableTts;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("Phase 8 test failed:", err);
  process.exit(1);
});
