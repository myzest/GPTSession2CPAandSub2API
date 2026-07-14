#!/usr/bin/env node

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

function createFakeElement(selector, options = {}) {
  const classes = new Set();

  return {
    selector,
    attributes: {},
    dataset: options.dataset || {},
    disabled: false,
    files: [],
    innerHTML: "",
    listeners: {},
    style: {},
    textContent: "",
    value: "",
    classList: {
      add(name) {
        classes.add(name);
      },
      remove(name) {
        classes.delete(name);
      },
      toggle(name, force) {
        if (force) {
          classes.add(name);
        } else {
          classes.delete(name);
        }
      },
    },
    addEventListener(type, handler) {
      this.listeners[type] = handler;
    },
    append() {},
    click() {
      return this.listeners.click?.({ target: this });
    },
    remove() {},
    select() {},
    setAttribute(name, value) {
      this.attributes[name] = String(value);
    },
  };
}

function loadPageScript(options = {}) {
  const htmlPath = path.join(__dirname, "..", "docs", "index.html");
  const html = fs.readFileSync(htmlPath, "utf8");
  const match = html.match(/<script>\s*([\s\S]*?)\s*<\/script>\s*<\/body>/);

  assert.ok(match, "expected docs/index.html to contain one inline script");

  const elements = new Map();
  const formatButtons = ["sub2api", "cpa", "cockpit", "9router", "codex", "axonhub", "codexmanager"].map((format) =>
    createFakeElement(`[data-format="${format}"]`, { dataset: { format } })
  );

  const document = {
    body: createFakeElement("body"),
    createElement(selector) {
      return createFakeElement(selector);
    },
    execCommand() {
      return true;
    },
    querySelector(selector) {
      if (!elements.has(selector)) {
        elements.set(selector, createFakeElement(selector));
      }
      return elements.get(selector);
    },
    querySelectorAll(selector) {
      return selector === "[data-format]" ? formatButtons : [];
    },
  };

  const context = {
    AbortController,
    DOMException,
    TextDecoder,
    TextEncoder,
    URL: {
      createObjectURL() {
        return "blob:test";
      },
      revokeObjectURL() {},
    },
    atob,
    btoa,
    clearTimeout,
    console,
    document,
    fetch: options.fetch,
    navigator: {
      clipboard: {
        async writeText() {},
      },
    },
    setTimeout,
  };

  vm.runInNewContext(match[1], context, { filename: "docs/index.html" });

  return { elements, formatButtons };
}

function dispatch(element, type) {
  assert.equal(typeof element.listeners[type], "function", `missing ${type} listener on ${element.selector}`);
  return element.listeners[type]({ target: element });
}

function jwtWithPayload(payload) {
  return [
    Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify(payload)).toString("base64url"),
    "sig",
  ].join(".");
}

function testSub2apiAccountUsesAccessTokenExpiry() {
  const { elements } = loadPageScript();
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  input.value = JSON.stringify({
    user: {
      email: "mark@example.com",
    },
    accessToken: jwtWithPayload({
      exp: 1780473960,
      "https://api.openai.com/auth": {
        chatgpt_account_id: "chatgpt-account-1",
      },
    }),
  });
  dispatch(input, "input");

  const document = JSON.parse(output.value);
  const account = document.accounts[0];

  assert.equal(document.expires_at, undefined);
  assert.equal(document.auto_pause_on_expired, undefined);
  assert.equal(document.accounts.length, 1);
  assert.equal(account.expires_at, 1780473960);
  assert.equal(account.auto_pause_on_expired, true);
}

function testSub2apiAccountsUseTheirOwnAccessTokenExpiry() {
  const { elements } = loadPageScript();
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  input.value = JSON.stringify([
    {
      email: "late@example.com",
      accessToken: jwtWithPayload({
        exp: 1780473960,
        "https://api.openai.com/auth": {
          chatgpt_account_id: "chatgpt-account-late",
        },
      }),
    },
    {
      email: "early@example.com",
      accessToken: jwtWithPayload({
        exp: 1780000000,
        "https://api.openai.com/auth": {
          chatgpt_account_id: "chatgpt-account-early",
        },
      }),
    },
  ]);
  dispatch(input, "input");

  const document = JSON.parse(output.value);

  assert.equal(document.expires_at, undefined);
  assert.equal(document.auto_pause_on_expired, undefined);
  assert.equal(document.accounts.length, 2);
  assert.equal(document.accounts[0].expires_at, 1780473960);
  assert.equal(document.accounts[0].auto_pause_on_expired, true);
  assert.equal(document.accounts[1].expires_at, 1780000000);
  assert.equal(document.accounts[1].auto_pause_on_expired, true);
}

function testSub2apiAccountWithRefreshTokenOmitsAccessTokenExpiry() {
  const { elements } = loadPageScript();
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  input.value = JSON.stringify({
    user: {
      email: "refreshable@example.com",
    },
    accessToken: jwtWithPayload({
      exp: 1780473960,
      "https://api.openai.com/auth": {
        chatgpt_account_id: "chatgpt-account-refreshable",
      },
    }),
    refreshToken: "real-refresh-token",
    expiresAt: "2026-06-01T00:00:00.000Z",
  });
  dispatch(input, "input");

  const document = JSON.parse(output.value);
  const account = document.accounts[0];

  assert.equal(account.expires_at, undefined);
  assert.equal(account.auto_pause_on_expired, undefined);
  assert.equal(account.credentials.expires_at, undefined);
  assert.equal(account.credentials.expires_in, undefined);
}

function testSyntheticIdTokenHasCodexParseableJwtFormat() {
  const { elements, formatButtons } = loadPageScript();
  const cpaButton = formatButtons.find((button) => button.dataset.format === "cpa");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(cpaButton, "click");
  input.value = JSON.stringify({
    user: {
      id: "user-test",
      email: "mark@example.com",
    },
    expires: "2026-08-06T14:29:36.155Z",
    account: {
      id: "00000000-0000-4000-9000-000000000000",
      planType: "plus",
    },
    accessToken: "access-token",
    sessionToken: "session-token",
  });
  dispatch(input, "input");

  const cpa = JSON.parse(output.value);
  const parts = cpa.id_token.split(".");

  assert.equal(cpa.id_token_synthetic, true);
  assert.equal(parts.length, 3);
  assert.ok(
    parts.every((part) => part.length > 0),
    "synthetic id_token must use non-empty header, payload, and signature segments"
  );

  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  assert.equal(payload.email, "mark@example.com");
  assert.equal(payload["https://api.openai.com/auth"].chatgpt_account_id, "00000000-0000-4000-9000-000000000000");
}

function testAxonHubAuthJsonUsesPlaceholderRefreshTokenWhenMissing() {
  const { elements, formatButtons } = loadPageScript();
  const axonHubButton = formatButtons.find((button) => button.dataset.format === "axonhub");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(axonHubButton, "click");
  input.value = JSON.stringify({
    user: {
      id: "user-test",
      email: "mark@example.com",
    },
    expires: "2026-08-06T14:29:36.155Z",
    account: {
      id: "00000000-0000-4000-9000-000000000000",
      planType: "plus",
    },
    accessToken: "access-token",
    sessionToken: "session-token",
  });
  dispatch(input, "input");

  const authJson = JSON.parse(output.value);

  assert.equal(authJson.auth_mode, "chatgpt");
  assert.equal(authJson.tokens.access_token, "access-token");
  assert.equal(authJson.tokens.refresh_token, "__missing_refresh_token__");
  assert.equal(authJson.tokens.id_token.split(".").length, 3);
  assert.equal(authJson.last_refresh, "2026-08-06T13:29:36.155Z");
  assert.equal(authJson.axonhub_refresh_token_placeholder, true);
  assert.equal(authJson.axonhub_note, "refresh_token is a placeholder; access_token works only until it expires.");
}

function testAxonHubAuthJsonPreservesRealRefreshToken() {
  const { elements, formatButtons } = loadPageScript();
  const axonHubButton = formatButtons.find((button) => button.dataset.format === "axonhub");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(axonHubButton, "click");
  input.value = JSON.stringify({
    user: {
      email: "mark@example.com",
    },
    expires: "2026-08-06T14:29:36.155Z",
    account: {
      id: "00000000-0000-4000-9000-000000000000",
      planType: "plus",
    },
    accessToken: "access-token",
    refreshToken: "real-refresh-token",
    idToken: "real.header.signature",
  });
  dispatch(input, "input");

  const authJson = JSON.parse(output.value);

  assert.equal(authJson.tokens.refresh_token, "real-refresh-token");
  assert.equal(authJson.tokens.id_token, "real.header.signature");
  assert.equal(authJson.axonhub_refresh_token_placeholder, undefined);
  assert.equal(authJson.axonhub_note, undefined);
}

function testCodexAuthJsonMatchesNativeShapeWhenMissingRefreshToken() {
  const { elements, formatButtons } = loadPageScript();
  const codexButton = formatButtons.find((button) => button.dataset.format === "codex");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(codexButton, "click");
  input.value = JSON.stringify({
    user: {
      id: "user-test",
      email: "mark@example.com",
    },
    expires: "2026-08-06T14:29:36.155Z",
    account: {
      id: "00000000-0000-4000-9000-000000000000",
      planType: "plus",
    },
    accessToken: "access-token",
    sessionToken: "session-token",
  });
  dispatch(input, "input");

  const authJson = JSON.parse(output.value);

  assert.equal(authJson.auth_mode, "chatgpt");
  assert.equal(authJson.OPENAI_API_KEY, null);
  assert.equal(authJson.tokens.access_token, "access-token");
  assert.equal(authJson.tokens.refresh_token, "");
  assert.equal(authJson.tokens.id_token.split(".").length, 3);
  assert.equal(authJson.tokens.account_id, "00000000-0000-4000-9000-000000000000");
  assert.match(authJson.last_refresh, /^\d{4}-\d{2}-\d{2}T/);
}

function testCodexAuthJsonPreservesRealRefreshTokenAndIdToken() {
  const { elements, formatButtons } = loadPageScript();
  const codexButton = formatButtons.find((button) => button.dataset.format === "codex");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(codexButton, "click");
  input.value = JSON.stringify({
    user: {
      email: "mark@example.com",
    },
    accessToken: "access-token",
    refreshToken: "real-refresh-token",
    idToken: "real.header.signature",
    tokens: {
      account_id: "chatgpt-account-1",
    },
  });
  dispatch(input, "input");

  const authJson = JSON.parse(output.value);

  assert.equal(authJson.auth_mode, "chatgpt");
  assert.equal(authJson.OPENAI_API_KEY, null);
  assert.equal(authJson.tokens.access_token, "access-token");
  assert.equal(authJson.tokens.refresh_token, "real-refresh-token");
  assert.equal(authJson.tokens.id_token, "real.header.signature");
  assert.equal(authJson.tokens.account_id, "chatgpt-account-1");
}

function testCodexManagerAuthJsonUsesEmptyRefreshTokenWhenMissing() {
  const { elements, formatButtons } = loadPageScript();
  const codexManagerButton = formatButtons.find((button) => button.dataset.format === "codexmanager");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(codexManagerButton, "click");
  input.value = JSON.stringify({
    user: {
      id: "user-test",
      email: "mark@example.com",
    },
    expires: "2026-08-06T14:29:36.155Z",
    account: {
      id: "00000000-0000-4000-9000-000000000000",
      planType: "plus",
    },
    accessToken: "access-token",
    sessionToken: "session-token",
  });
  dispatch(input, "input");

  const authJson = JSON.parse(output.value);

  assert.equal(authJson.tokens.access_token, "access-token");
  assert.equal(authJson.tokens.refresh_token, "");
  assert.equal(authJson.tokens.id_token, "");
  assert.equal(authJson.tokens.account_id, "00000000-0000-4000-9000-000000000000");
  assert.equal(authJson.meta.label, "mark@example.com");
  assert.equal(authJson.meta.note, "Imported from ChatGPT session");
}

function testCodexManagerAuthJsonPreservesRealRefreshAndMetadata() {
  const { elements, formatButtons } = loadPageScript();
  const codexManagerButton = formatButtons.find((button) => button.dataset.format === "codexmanager");
  const input = elements.get("#session-input");
  const output = elements.get("#output");

  dispatch(codexManagerButton, "click");
  input.value = JSON.stringify({
    user: {
      email: "mark@example.com",
    },
    accessToken: "access-token",
    refreshToken: "real-refresh-token",
    idToken: "real.header.signature",
    workspaceId: "workspace-1",
    chatgptAccountId: "chatgpt-account-1",
  });
  dispatch(input, "input");

  const authJson = JSON.parse(output.value);

  assert.equal(authJson.tokens.refresh_token, "real-refresh-token");
  assert.equal(authJson.tokens.id_token, "real.header.signature");
  assert.equal(authJson.tokens.chatgpt_account_id, "chatgpt-account-1");
  assert.equal(authJson.meta.workspace_id, "workspace-1");
  assert.equal(authJson.meta.chatgpt_account_id, "chatgpt-account-1");
}

function testDownloadAliveButtonHasClickHandler() {
  const { elements } = loadPageScript();
  const downloadAliveOutput = elements.get("#download-alive-output");

  assert.equal(
    typeof downloadAliveOutput.listeners.click,
    "function",
    "expected 导出可用 button to be wired to its click handler",
  );
}

async function testUsageQueryUsesSub2apiQuotaRequestAndRendersWindows() {
  const requests = [];
  const { elements } = loadPageScript({
    async fetch(url, options) {
      requests.push({ url, options });
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            plan_type: "plus",
            rate_limit: {
              primary_window: {
                used_percent: 25.4,
                limit_window_seconds: 18000,
                reset_at: 1893456000,
              },
              secondary_window: {
                used_percent: 60,
                limit_window_seconds: 604800,
                reset_at: 1893542400,
              },
            },
            rate_limit_reset_credits: {
              available_count: 2,
            },
          };
        },
      };
    },
  });
  const input = elements.get("#session-input");
  const queryUsage = elements.get("#query-usage");
  const accountBody = elements.get("#account-body");

  input.value = JSON.stringify({
    user: { email: "usage@example.com" },
    account: { id: "chatgpt-account-usage" },
    accessToken: jwtWithPayload({ exp: 1893456000 }),
  });
  dispatch(input, "input");
  await dispatch(queryUsage, "click");

  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "https://chatgpt.com/backend-api/wham/usage");
  assert.equal(requests[0].options.method, "GET");
  assert.equal(requests[0].options.headers["chatgpt-account-id"], "chatgpt-account-usage");
  assert.equal(requests[0].options.headers["openai-beta"], "codex-1");
  assert.equal(requests[0].options.headers.Originator, "Codex Desktop");
  assert.match(requests[0].options.headers.Authorization, /^Bearer /);
  assert.equal(requests[0].options.credentials, "omit");
  assert.match(accountBody.innerHTML, /5h<\/strong> 25\.4%/);
  assert.match(accountBody.innerHTML, /7d<\/strong> 60%/);
  assert.match(accountBody.innerHTML, /重置券 2/);
  assert.equal(elements.get("#download-reset-credit-output").disabled, false);
  assert.equal(elements.get("#download-reset-credit-output").textContent, "导出拥有重置次数的账号 (1)");
  assert.equal(typeof elements.get("#download-reset-credit-output").listeners.click, "function");
  assert.match(elements.get("#stat-usage-5h-50").innerHTML, /<strong>1<\/strong>/);
  assert.match(elements.get("#stat-usage-5h-10").innerHTML, /<strong>0<\/strong>/);
  assert.match(elements.get("#stat-usage-7d-50").innerHTML, /<strong>0<\/strong>/);
  assert.match(elements.get("#stat-reset-credit").innerHTML, /<strong>1<\/strong>/);
}

async function testUsageQueryRejectsMissingAccountIdWithoutNetworkRequest() {
  let fetchCount = 0;
  const { elements } = loadPageScript({
    async fetch() {
      fetchCount += 1;
      throw new Error("unexpected fetch");
    },
  });
  const input = elements.get("#session-input");
  const queryUsage = elements.get("#query-usage");

  input.value = JSON.stringify({
    user: { email: "missing-account@example.com" },
    accessToken: jwtWithPayload({ exp: 1893456000, email: "missing-account@example.com" }),
  });
  dispatch(input, "input");
  await dispatch(queryUsage, "click");

  assert.equal(fetchCount, 0);
  assert.match(elements.get("#account-body").innerHTML, /缺少账号 ID/);
}

async function testExportAliveRequires401AndSelectedUsageBelowLimit() {
  const { elements } = loadPageScript({
    async fetch(url) {
      if (url === "https://api.openai.com/v1/me") {
        return {
          status: 200,
          headers: { get() { return null; } },
        };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            rate_limit: {
              primary_window: { used_percent: 25, limit_window_seconds: 18000 },
              secondary_window: { used_percent: 60, limit_window_seconds: 604800 },
            },
          };
        },
      };
    },
  });
  const input = elements.get("#session-input");
  const queryUsage = elements.get("#query-usage");
  const check401 = elements.get("#check-401");
  const downloadAlive = elements.get("#download-alive-output");
  const downloadFilteredAlive = elements.get("#download-filtered-alive-output");
  const windowFilter = elements.get("#usage-window-filter");
  const percentFilter = elements.get("#usage-percent-filter");

  input.value = JSON.stringify({
    user: { email: "filter@example.com" },
    account: { id: "chatgpt-account-filter" },
    accessToken: jwtWithPayload({ exp: 1893456000 }),
  });
  dispatch(input, "input");
  windowFilter.value = "fiveHour";
  percentFilter.value = "30";
  await dispatch(queryUsage, "click");
  assert.equal(downloadAlive.disabled, true, "usage alone must not make the account exportable");
  assert.equal(downloadFilteredAlive.disabled, true, "usage alone must not make the account filter-exportable");

  await dispatch(check401, "click");
  assert.equal(downloadAlive.disabled, false, "401 success must enable unfiltered alive export");
  assert.equal(downloadFilteredAlive.disabled, false, "25% must pass the 5h < 30% filter after 401 succeeds");
  assert.equal(elements.get("#check-401-alive-count").textContent, "筛选可导出 1 / 可用 1");
  assert.match(elements.get("#stat-available").innerHTML, /<strong>1<\/strong>/);

  percentFilter.value = "25";
  dispatch(percentFilter, "input");
  assert.equal(downloadAlive.disabled, false, "unfiltered alive export must ignore the usage threshold");
  assert.equal(downloadFilteredAlive.disabled, true, "usage equal to the threshold must not pass a strict below filter");

  windowFilter.value = "sevenDay";
  percentFilter.value = "61";
  dispatch(windowFilter, "change");
  assert.equal(downloadFilteredAlive.disabled, false, "60% must pass the 7d < 61% filter");
  assert.equal(typeof downloadFilteredAlive.listeners.click, "function");
}

async function testAccountStatisticsCountsActual401Responses() {
  const { elements } = loadPageScript({
    async fetch(url) {
      assert.equal(url, "https://api.openai.com/v1/me");
      return {
        status: 401,
        headers: { get() { return null; } },
      };
    },
  });
  const input = elements.get("#session-input");
  input.value = JSON.stringify({
    user: { email: "dead@example.com" },
    account: { id: "chatgpt-account-dead" },
    accessToken: jwtWithPayload({ exp: 1893456000 }),
  });
  dispatch(input, "input");
  await dispatch(elements.get("#check-401"), "click");

  assert.match(elements.get("#stat-401").innerHTML, /<strong>1<\/strong>/);
  assert.match(elements.get("#stat-available").innerHTML, /<strong>0<\/strong>/);
}

async function main() {
  testSub2apiAccountUsesAccessTokenExpiry();
  testSub2apiAccountsUseTheirOwnAccessTokenExpiry();
  testSub2apiAccountWithRefreshTokenOmitsAccessTokenExpiry();
  testSyntheticIdTokenHasCodexParseableJwtFormat();
  testAxonHubAuthJsonUsesPlaceholderRefreshTokenWhenMissing();
  testAxonHubAuthJsonPreservesRealRefreshToken();
  testCodexAuthJsonMatchesNativeShapeWhenMissingRefreshToken();
  testCodexAuthJsonPreservesRealRefreshTokenAndIdToken();
  testCodexManagerAuthJsonUsesEmptyRefreshTokenWhenMissing();
  testCodexManagerAuthJsonPreservesRealRefreshAndMetadata();
  testDownloadAliveButtonHasClickHandler();
  await testUsageQueryUsesSub2apiQuotaRequestAndRendersWindows();
  await testUsageQueryRejectsMissingAccountIdWithoutNetworkRequest();
  await testExportAliveRequires401AndSelectedUsageBelowLimit();
  await testAccountStatisticsCountsActual401Responses();
  console.log("convert-session tests passed");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
