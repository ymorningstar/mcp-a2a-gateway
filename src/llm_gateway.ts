/**
 * Universal bring-your-own-key (BYOK) LLM gateway.
 *
 * Self-contained: 85-provider catalog, AES-256-GCM key vault, live model
 * discovery with curated fallback, ordered provider:model chains, circuit
 * breaker, jittered 429/5xx retry, usage ledger, and CLI wiring. Uses only
 * node standard library; the transport is injectable so tests never call the
 * network. Inference is real when a key is configured; `--offline` returns an
 * explicit deterministic summary instead of pretending a model answered.
 */

import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

export type ProviderKind = "free" | "cloud" | "local" | "custom";
export type Wire = "openai" | "anthropic" | "google" | "ollama";

export interface Provider {
  id: string;
  label: string;
  kind: ProviderKind;
  baseUrl: string;
  wire: Wire;
  env: string;
  models: string[];
  note: string;
}

export class GatewayError extends Error {}

type CatalogRow = [string, string, ProviderKind, string, Wire, string, string, string];

// id, label, kind, base URL, wire, env var, curated models, note
const ROWS: CatalogRow[] = [
  ["openai", "OpenAI", "cloud", "https://api.openai.com/v1", "openai", "OPENAI_API_KEY", "gpt-4.1-mini,gpt-4o-mini,o4-mini", "flagship"],
  ["anthropic", "Anthropic", "cloud", "https://api.anthropic.com/v1", "anthropic", "ANTHROPIC_API_KEY", "claude-sonnet-4-5,claude-haiku-4-5", "flagship"],
  ["google", "Google Gemini", "free", "https://generativelanguage.googleapis.com/v1beta", "google", "GEMINI_API_KEY", "gemini-2.5-flash,gemini-2.5-pro", "free tier"],
  ["azure-openai", "Azure OpenAI", "cloud", "https://{resource}.openai.azure.com/openai/v1", "openai", "AZURE_OPENAI_API_KEY", "gpt-4o-mini,gpt-4.1", "set base URL"],
  ["aws-bedrock", "AWS Bedrock", "cloud", "https://bedrock-runtime.{region}.amazonaws.com", "openai", "AWS_ACCESS_KEY_ID", "anthropic.claude-3-5-sonnet-v2", "SigV4 not built in"],
  ["mistral", "Mistral AI", "free", "https://api.mistral.ai/v1", "openai", "MISTRAL_API_KEY", "mistral-large-latest,mistral-small-latest", "free tier"],
  ["cohere", "Cohere", "cloud", "https://api.cohere.ai/compatibility/v1", "openai", "COHERE_API_KEY", "command-r-plus-08-2024", "compat API"],
  ["groq", "Groq", "free", "https://api.groq.com/openai/v1", "openai", "GROQ_API_KEY", "llama-3.3-70b-versatile,llama-3.1-8b-instant", "free tier"],
  ["together", "Together AI", "cloud", "https://api.together.xyz/v1", "openai", "TOGETHER_API_KEY", "meta-llama/Llama-3.3-70B-Instruct-Turbo", ""],
  ["fireworks", "Fireworks AI", "cloud", "https://api.fireworks.ai/inference/v1", "openai", "FIREWORKS_API_KEY", "accounts/fireworks/models/llama-v3p3-70b-instruct", ""],
  ["deepinfra", "DeepInfra", "cloud", "https://api.deepinfra.com/v1/openai", "openai", "DEEPINFRA_API_KEY", "meta-llama/Llama-3.3-70B-Instruct", ""],
  ["openrouter", "OpenRouter", "free", "https://openrouter.ai/api/v1", "openai", "OPENROUTER_API_KEY", "openrouter/auto,deepseek/deepseek-chat", "free models available"],
  ["novita", "Novita AI", "free", "https://api.novita.ai/v3/openai", "openai", "NOVITA_API_KEY", "deepseek/deepseek-v3", "free credits"],
  ["hyperbolic", "Hyperbolic", "cloud", "https://api.hyperbolic.xyz/v1", "openai", "HYPERBOLIC_API_KEY", "meta-llama/Llama-3.3-70B-Instruct", ""],
  ["lambda", "Lambda Labs", "cloud", "https://api.lambdalabs.com/v1", "openai", "LAMBDA_API_KEY", "llama3.3-70b-instruct-fp8", ""],
  ["baseten", "Baseten", "cloud", "https://inference.baseten.co/v1", "openai", "BASETEN_API_KEY", "llama-3-3-70b-instruct", ""],
  ["nebius", "Nebius AI Studio", "free", "https://api.studio.nebius.ai/v1", "openai", "NEBIUS_API_KEY", "meta-llama/Llama-3.3-70B-Instruct", "free tier"],
  ["cerebras", "Cerebras", "free", "https://api.cerebras.ai/v1", "openai", "CEREBRAS_API_KEY", "llama3.3-70b", "free tier"],
  ["sambanova", "SambaNova", "free", "https://api.sambanova.ai/v1", "openai", "SAMBANOVA_API_KEY", "Meta-Llama-3.3-70B-Instruct", "free tier"],
  ["perplexity", "Perplexity", "cloud", "https://api.perplexity.ai", "openai", "PPLX_API_KEY", "sonar,sonar-pro", "search-grounded"],
  ["xai", "xAI", "cloud", "https://api.x.ai/v1", "openai", "XAI_API_KEY", "grok-3-mini,grok-4", ""],
  ["deepseek", "DeepSeek", "cloud", "https://api.deepseek.com/v1", "openai", "DEEPSEEK_API_KEY", "deepseek-chat,deepseek-reasoner", ""],
  ["moonshot", "Moonshot Kimi", "cloud", "https://api.moonshot.cn/v1", "openai", "MOONSHOT_API_KEY", "moonshot-v1-8k,kimi-k2", "China"],
  ["zhipu", "Zhipu GLM", "free", "https://open.bigmodel.cn/api/paas/v4", "openai", "ZHIPU_API_KEY", "glm-4-flash,glm-4-plus", "free flash tier"],
  ["minimax", "MiniMax", "cloud", "https://api.minimax.chat/v1", "openai", "MINIMAX_API_KEY", "abab6.5s-chat", "China"],
  ["dashscope", "Alibaba Qwen", "cloud", "https://dashscope.aliyuncs.com/compatible-mode/v1", "openai", "DASHSCOPE_API_KEY", "qwen-plus,qwen-max", "China/global"],
  ["baidu-qianfan", "Baidu Qianfan", "cloud", "https://qianfan.baidubce.com/v2", "openai", "QIANFAN_API_KEY", "ernie-4.0-8k", "China"],
  ["volcengine", "ByteDance Ark", "cloud", "https://ark.cn-beijing.volces.com/api/v3", "openai", "ARK_API_KEY", "doubao-pro-32k", "China"],
  ["yi", "01.AI Yi", "cloud", "https://api.lingyiwanwu.com/v1", "openai", "YI_API_KEY", "yi-lightning,yi-large", "China"],
  ["baichuan", "Baichuan", "cloud", "https://api.baichuan-ai.com/v1", "openai", "BAICHUAN_API_KEY", "Baichuan4", "China"],
  ["stepfun", "StepFun", "cloud", "https://api.stepfun.com/v1", "openai", "STEPFUN_API_KEY", "step-2-16k", "China"],
  ["siliconflow", "SiliconFlow", "free", "https://api.siliconflow.cn/v1", "openai", "SILICONFLOW_API_KEY", "Qwen/Qwen2.5-72B-Instruct", "free models"],
  ["upstage", "Upstage", "cloud", "https://api.upstage.ai/v1", "openai", "UPSTAGE_API_KEY", "solar-pro", "Korea"],
  ["naver", "Naver HyperCLOVA", "cloud", "https://clovastudio.stream.ntruss.com/v1/openai", "openai", "NAVER_API_KEY", "HCX-003", "Korea"],
  ["kakao", "Kakao", "cloud", "https://api.kakao.com/v1", "openai", "KAKAO_API_KEY", "kakao-llm", "Korea"],
  ["sarvam", "Sarvam AI", "cloud", "https://api.sarvam.ai/v1", "openai", "SARVAM_API_KEY", "sarvam-m", "India"],
  ["krutrim", "Krutrim", "cloud", "https://cloud.olakrutrim.com/v1", "openai", "KRUTRIM_API_KEY", "krutrim-2", "India"],
  ["ai21", "AI21 Labs", "cloud", "https://api.ai21.com/studio/v1", "openai", "AI21_API_KEY", "jamba-1.5-mini", "Israel"],
  ["aleph-alpha", "Aleph Alpha", "cloud", "https://api.aleph-alpha.com", "openai", "ALEPH_ALPHA_API_KEY", "llama-3.1-70b-instruct", "EU"],
  ["writer", "Writer Palmyra", "cloud", "https://api.writer.com/v1", "openai", "WRITER_API_KEY", "palmyra-x-004", ""],
  ["ibm-watsonx", "IBM watsonx", "cloud", "https://{region}.ml.cloud.ibm.com/ml/v1", "openai", "IBM_API_KEY", "ibm/granite-3-8b-instruct", "set base URL"],
  ["databricks", "Databricks", "cloud", "https://{workspace}.cloud.databricks.com/serving-endpoints", "openai", "DATABRICKS_TOKEN", "databricks-meta-llama-3-3-70b", "set base URL"],
  ["snowflake", "Snowflake Cortex", "cloud", "https://{account}.snowflakecomputing.com/api/v2/cortex", "openai", "SNOWFLAKE_TOKEN", "llama3.3-70b", "set base URL"],
  ["nvidia-nim", "NVIDIA NIM", "free", "https://integrate.api.nvidia.com/v1", "openai", "NVIDIA_API_KEY", "meta/llama-3.3-70b-instruct", "free credits"],
  ["cloudflare", "Cloudflare Workers AI", "free", "https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1", "openai", "CLOUDFLARE_API_TOKEN", "@cf/meta/llama-3.3-70b-instruct-fp8-fast", "free tier"],
  ["github-models", "GitHub Models", "free", "https://models.inference.ai.azure.com", "openai", "GITHUB_TOKEN", "gpt-4o-mini,Llama-3.3-70B-Instruct", "free with GitHub token"],
  ["replicate", "Replicate", "cloud", "https://api.replicate.com/v1", "openai", "REPLICATE_API_TOKEN", "meta/llama-3.3-70b-instruct", "predictions API"],
  ["huggingface", "Hugging Face", "free", "https://api-inference.huggingface.co/v1", "openai", "HF_TOKEN", "meta-llama/Llama-3.3-70B-Instruct", "router"],
  ["fal", "fal.ai", "cloud", "https://fal.run", "openai", "FAL_KEY", "fal-ai/any-llm", ""],
  ["portkey", "Portkey", "cloud", "https://api.portkey.ai/v1", "openai", "PORTKEY_API_KEY", "gpt-4o-mini", "routing gateway"],
  ["helicone", "Helicone", "cloud", "https://oai.helicone.ai/v1", "openai", "HELICONE_API_KEY", "gpt-4o-mini", "observability gateway"],
  ["litellm", "LiteLLM proxy", "custom", "http://127.0.0.1:4000/v1", "openai", "LITELLM_API_KEY", "gpt-4o-mini", "self-hosted router"],
  ["unify", "Unify", "cloud", "https://api.unify.ai/v0", "openai", "UNIFY_API_KEY", "gpt-4o-mini@openai", "router"],
  ["eden-ai", "Eden AI", "cloud", "https://api.edenai.run/v2", "openai", "EDEN_API_KEY", "openai/gpt-4o-mini", "aggregator"],
  ["aimlapi", "AI/ML API", "cloud", "https://api.aimlapi.com/v1", "openai", "AIMLAPI_KEY", "gpt-4o-mini", "aggregator"],
  ["chutes", "Chutes", "free", "https://llm.chutes.ai/v1", "openai", "CHUTES_API_KEY", "deepseek-ai/DeepSeek-V3", "decentralised"],
  ["requesty", "Requesty", "cloud", "https://router.requesty.ai/v1", "openai", "REQUESTY_API_KEY", "openai/gpt-4o-mini", "router"],
  ["voyage", "Voyage AI", "cloud", "https://api.voyageai.com/v1", "openai", "VOYAGE_API_KEY", "voyage-3", "embeddings + chat"],
  ["jina", "Jina AI", "free", "https://api.jina.ai/v1", "openai", "JINA_API_KEY", "jina-chat", "embeddings + chat"],
  ["nomic", "Nomic", "free", "https://atlas.nomic.ai/v1", "openai", "NOMIC_API_KEY", "nomic-embed-text", "embeddings"],
  ["ollama-cloud", "Ollama Cloud", "cloud", "https://ollama.com/v1", "openai", "OLLAMA_API_KEY", "gpt-oss:120b", "hosted Ollama"],
  ["codestral", "Mistral Codestral", "free", "https://codestral.mistral.ai/v1", "openai", "CODESTRAL_API_KEY", "codestral-latest", "code"],
  ["vertex-ai", "Google Vertex AI", "cloud", "https://{region}-aiplatform.googleapis.com/v1", "google", "GOOGLE_APPLICATION_CREDENTIALS", "gemini-2.5-flash", "service account"],
  ["ollama", "Ollama (local)", "local", "http://127.0.0.1:11434", "ollama", "", "llama3.2,qwen2.5-coder", "no key"],
  ["lmstudio", "LM Studio", "local", "http://127.0.0.1:1234/v1", "openai", "LMSTUDIO_API_KEY", "local-model", "no key by default"],
  ["llama-cpp", "llama.cpp server", "local", "http://127.0.0.1:8080/v1", "openai", "LLAMA_CPP_API_KEY", "local-model", "no key by default"],
  ["vllm", "vLLM", "local", "http://127.0.0.1:8000/v1", "openai", "VLLM_API_KEY", "local-model", ""],
  ["sglang", "SGLang", "local", "http://127.0.0.1:30000/v1", "openai", "SGLANG_API_KEY", "local-model", ""],
  ["localai", "LocalAI", "local", "http://127.0.0.1:8080/v1", "openai", "LOCALAI_API_KEY", "local-model", ""],
  ["jan", "Jan", "local", "http://127.0.0.1:1337/v1", "openai", "JAN_API_KEY", "local-model", ""],
  ["gpt4all", "GPT4All", "local", "http://127.0.0.1:4891/v1", "openai", "GPT4ALL_API_KEY", "local-model", ""],
  ["koboldcpp", "KoboldCpp", "local", "http://127.0.0.1:5001/api/v1", "openai", "KOBOLDCPP_API_KEY", "local-model", ""],
  ["textgen-webui", "Text Generation WebUI", "local", "http://127.0.0.1:5000/v1", "openai", "TEXTGEN_API_KEY", "local-model", ""],
  ["tabby", "Tabby", "local", "http://127.0.0.1:8080/v1", "openai", "TABBY_API_KEY", "local-model", "code"],
  ["tgi", "Text Generation Inference", "local", "http://127.0.0.1:8080/v1", "openai", "TGI_API_KEY", "local-model", "Hugging Face TGI"],
  ["xinference", "Xinference", "local", "http://127.0.0.1:9997/v1", "openai", "XINFERENCE_API_KEY", "local-model", ""],
  ["ramalama", "RamaLama", "local", "http://127.0.0.1:8080/v1", "openai", "", "local-model", "containerised"],
  ["docker-model", "Docker Model Runner", "local", "http://localhost:12434/engines/v1", "openai", "", "local-model", ""],
  ["lemonade", "Lemonade", "local", "http://localhost:8000/api/v1", "openai", "LEMONADE_API_KEY", "local-model", ""],
  ["open-webui", "Open WebUI", "local", "http://localhost:3000/api", "openai", "OPENWEBUI_API_KEY", "local-model", ""],
  ["llama-swap", "llama-swap", "local", "http://127.0.0.1:9090/v1", "openai", "", "local-model", ""],
  ["anythingllm", "AnythingLLM", "local", "http://localhost:3001/api/v1", "openai", "ANYTHINGLLM_API_KEY", "local-model", ""],
  ["librechat", "LibreChat", "local", "http://localhost:3080/api", "openai", "LIBRECHAT_API_KEY", "local-model", ""],
  ["msty", "Msty", "local", "http://localhost:1080/v1", "openai", "", "local-model", ""],
  ["custom", "Custom endpoint", "custom", "{base_url}", "openai", "CUSTOM_API_KEY", "your-model", "set --base"],
];

export const CATALOG: Provider[] = ROWS.map(
  ([id, label, kind, baseUrl, wire, env, models, note]) => ({
    id,
    label,
    kind,
    baseUrl,
    wire,
    env,
    models: models.split(","),
    note,
  }),
);
export const BY_ID = new Map(CATALOG.map((provider) => [provider.id, provider]));

export function providerById(id: string): Provider {
  const provider = BY_ID.get(id);
  if (!provider) throw new GatewayError(`unknown provider '${id}'`);
  return provider;
}

// ------------------------------------------------------------------- vault

function decodeMaster(value: string): Buffer {
  const hex = /^[0-9a-fA-F]{64}$/.test(value.trim());
  if (hex) return Buffer.from(value.trim(), "hex");
  const raw = Buffer.from(value.trim(), "base64");
  if (raw.length === 32) return raw;
  throw new GatewayError("LLM_VAULT_KEY must be 32 bytes as hex (64 chars) or base64");
}

function loadMaster(vaultPath: string): Buffer {
  const env = process.env.LLM_VAULT_KEY;
  if (env) return decodeMaster(env);
  const keyPath = vaultPath.replace(/\.json$/, ".key");
  if (existsSync(keyPath)) return Buffer.from(readFileSync(keyPath, "utf8").trim(), "hex");
  const master = randomBytes(32);
  mkdirSync(path.dirname(vaultPath), { recursive: true });
  writeFileSync(keyPath, master.toString("hex"), { encoding: "utf8", mode: 0o600 });
  return master;
}

interface VaultEntry {
  nonce: string;
  tag: string;
  ciphertext: string;
}

export class KeyVault {
  readonly path: string;
  private readonly master: Buffer;

  constructor(vaultPath: string, masterKey?: Buffer) {
    this.path = vaultPath;
    this.master = masterKey ?? loadMaster(vaultPath);
    if (this.master.length !== 32) throw new GatewayError("vault master key must be 32 bytes");
  }

  private read(): Record<string, VaultEntry> {
    if (!existsSync(this.path)) return {};
    const payload = JSON.parse(readFileSync(this.path, "utf8")) as { entries?: Record<string, VaultEntry> };
    return payload.entries ?? {};
  }

  private write(entries: Record<string, VaultEntry>): void {
    mkdirSync(path.dirname(this.path), { recursive: true });
    writeFileSync(
      this.path,
      JSON.stringify({ version: 1, algorithm: "AES-256-GCM", entries }, null, 2),
      { encoding: "utf8", mode: 0o600 },
    );
  }

  set(provider: string, key: string): void {
    if (!BY_ID.has(provider)) throw new GatewayError(`unknown provider '${provider}'`);
    if (!key.trim()) throw new GatewayError("empty key");
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.master, nonce);
    cipher.setAAD(Buffer.from(provider));
    const ciphertext = Buffer.concat([cipher.update(key, "utf8"), cipher.final()]);
    const entries = this.read();
    entries[provider] = {
      nonce: nonce.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };
    this.write(entries);
  }

  get(provider: string): string | undefined {
    const entry = this.read()[provider];
    if (!entry) return undefined;
    try {
      const decipher = createDecipheriv("aes-256-gcm", this.master, Buffer.from(entry.nonce, "base64"));
      decipher.setAAD(Buffer.from(provider));
      decipher.setAuthTag(Buffer.from(entry.tag, "base64"));
      return Buffer.concat([
        decipher.update(Buffer.from(entry.ciphertext, "base64")),
        decipher.final(),
      ]).toString("utf8");
    } catch {
      throw new GatewayError(`vault entry for '${provider}' cannot be decrypted`);
    }
  }

  providers(): string[] {
    return Object.keys(this.read()).sort();
  }

  remove(provider: string): boolean {
    const entries = this.read();
    if (!(provider in entries)) return false;
    delete entries[provider];
    this.write(entries);
    return true;
  }
}

// --------------------------------------------------------- breaker / ledger

export class CircuitBreaker {
  private failures = new Map<string, number>();
  private openUntil = new Map<string, number>();

  constructor(
    readonly threshold = 3,
    readonly cooldownMs = 30_000,
    private readonly now: () => number = () => Date.now(),
  ) {}

  allow(provider: string): boolean {
    const until = this.openUntil.get(provider) ?? 0;
    if (until && this.now() < until) return false;
    if (until) {
      this.openUntil.delete(provider);
      this.failures.set(provider, 0);
    }
    return true;
  }

  success(provider: string): void {
    this.failures.set(provider, 0);
    this.openUntil.delete(provider);
  }

  failure(provider: string): void {
    const count = (this.failures.get(provider) ?? 0) + 1;
    this.failures.set(provider, count);
    if (count >= this.threshold) this.openUntil.set(provider, this.now() + this.cooldownMs);
  }

  state(provider: string): "open" | "closed" {
    return this.allow(provider) ? "closed" : "open";
  }
}

export interface LedgerRow {
  ts?: string;
  provider: string;
  model: string;
  status: string;
  mode: string;
  error?: string;
  latency_ms?: number;
  prompt_tokens?: number;
  completion_tokens?: number;
}

export class UsageLedger {
  constructor(readonly path: string) {}

  record(entry: LedgerRow): void {
    mkdirSync(path.dirname(this.path), { recursive: true });
    const row = { ts: new Date().toISOString(), ...entry };
    appendFileSync(this.path, `${JSON.stringify(row)}\n`, "utf8");
  }

  tail(limit = 20): LedgerRow[] {
    if (!existsSync(this.path)) return [];
    const lines = readFileSync(this.path, "utf8").split("\n").filter(Boolean).slice(-limit);
    const rows: LedgerRow[] = [];
    for (const line of lines) {
      try {
        rows.push(JSON.parse(line) as LedgerRow);
      } catch {
        // skip malformed ledger lines
      }
    }
    return rows;
  }
}

// ---------------------------------------------------------------- transport

export interface TransportResponse {
  status: number;
  body: unknown;
}
export type Transport = (
  method: string,
  url: string,
  headers: Record<string, string>,
  payload: unknown,
  timeoutMs: number,
) => Promise<TransportResponse>;

export const fetchTransport: Transport = async (method, url, headers, payload, timeoutMs) => {
  const init: RequestInit = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
  if (payload !== undefined) init.body = JSON.stringify(payload);
  const response = await fetch(url, init);
  const text = await response.text();
  let body: unknown = text;
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    // keep text
  }
  return { status: response.status, body };
};

function joinUrl(base: string, suffix: string): string {
  return `${base.replace(/\/+$/, "")}/${suffix.replace(/^\/+/, "")}`;
}

function headersFor(provider: Provider, key?: string): Record<string, string> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (key) {
    if (provider.wire === "anthropic") {
      headers["x-api-key"] = key;
      headers["anthropic-version"] = "2023-06-01";
    } else {
      headers.authorization = `Bearer ${key}`;
    }
  }
  return headers;
}

function chatRequest(provider: Provider, model: string, key: string | undefined, prompt: string, maxTokens: number) {
  const headers = headersFor(provider, key);
  const messages = [{ role: "user", content: prompt }];
  if (provider.wire === "anthropic") {
    return {
      url: joinUrl(provider.baseUrl, "messages"),
      headers,
      payload: { model, max_tokens: maxTokens, messages },
    };
  }
  if (provider.wire === "google") {
    const suffix = key ? `models/${model}:generateContent?key=${key}` : `models/${model}:generateContent`;
    return {
      url: joinUrl(provider.baseUrl, suffix),
      headers,
      payload: {
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { maxOutputTokens: maxTokens },
      },
    };
  }
  if (provider.wire === "ollama") {
    return {
      url: joinUrl(provider.baseUrl, "api/chat"),
      headers,
      payload: { model, messages, stream: false },
    };
  }
  return {
    url: joinUrl(provider.baseUrl, "chat/completions"),
    headers,
    payload: { model, messages, max_tokens: maxTokens },
  };
}

function parseModels(body: unknown): string[] {
  const data = (body as { data?: unknown; models?: unknown })?.data;
  const list = Array.isArray(data) ? data : Array.isArray((body as { models?: unknown })?.models) ? (body as { models: unknown[] }).models : [];
  const models: string[] = [];
  for (const item of list) {
    if (typeof item === "string") models.push(item);
    else if (item && typeof item === "object") {
      const candidate = (item as { id?: string; name?: string; model?: string }).id
        ?? (item as { name?: string }).name
        ?? (item as { model?: string }).model;
      if (typeof candidate === "string" && candidate) models.push(candidate);
    }
  }
  return [...new Set(models)].sort();
}

function parseAnswer(provider: Provider, body: unknown): { text: string; tokens: Record<string, number> } {
  const tokens: Record<string, number> = {};
  const record = (body ?? {}) as Record<string, unknown>;
  const usage = (record.usage ?? record.usageMetadata ?? {}) as Record<string, number>;
  if (typeof usage.prompt_tokens === "number") tokens.prompt = usage.prompt_tokens;
  else if (typeof usage.input_tokens === "number") tokens.prompt = usage.input_tokens;
  if (typeof usage.completion_tokens === "number") tokens.completion = usage.completion_tokens;
  else if (typeof usage.output_tokens === "number") tokens.completion = usage.output_tokens;
  if (provider.wire === "anthropic") {
    const content = (record.content ?? []) as { text?: string }[];
    return { text: content.map((block) => block.text ?? "").join(""), tokens };
  }
  if (provider.wire === "google") {
    const candidates = (record.candidates ?? []) as { content?: { parts?: { text?: string }[] } }[];
    const parts = candidates[0]?.content?.parts ?? [];
    return { text: parts.map((part) => part.text ?? "").join(""), tokens };
  }
  if (provider.wire === "ollama") {
    const message = (record.message ?? {}) as { content?: string };
    if (typeof record.prompt_eval_count === "number") tokens.prompt = record.prompt_eval_count;
    if (typeof record.eval_count === "number") tokens.completion = record.eval_count;
    return { text: String(message.content ?? record.response ?? ""), tokens };
  }
  const choices = (record.choices ?? []) as { message?: { content?: string } }[];
  return { text: choices[0]?.message?.content ?? "", tokens };
}

export function offlineAnswer(prompt: string, context?: string, limit = 800): string {
  const basis = context ?? prompt;
  const summary = basis.split(/\r?\n/).map((line) => line.trim()).filter(Boolean).slice(0, 3).join(" ");
  return summary ? `[offline deterministic] ${summary.slice(0, limit)}` : "[offline deterministic] no input";
}

// ----------------------------------------------------------------- gateway

export interface ChainItem {
  provider: string;
  model: string;
}

export function parseChain(chain: string): ChainItem[] {
  const items: ChainItem[] = [];
  for (const raw of chain.split(",")) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const [providerId, ...rest] = trimmed.split(":");
    const provider = BY_ID.get(providerId ?? "");
    if (!provider) throw new GatewayError(`unknown provider '${providerId}' in chain`);
    const model = rest.join(":") || provider.models[0];
    if (!model) throw new GatewayError(`chain item '${trimmed}' needs provider:model`);
    items.push({ provider: provider.id, model });
  }
  if (!items.length) throw new GatewayError("empty provider chain");
  return items;
}

export interface Discovery {
  provider: string;
  models: string[];
  source: "live" | "curated";
  error: string;
}

export interface Answer {
  text: string;
  provider: string;
  model: string;
  mode: "live" | "offline-deterministic";
  attempts: Record<string, unknown>[];
  tokens: Record<string, number>;
  latencyMs: number;
}

export interface GatewayOptions {
  vault: KeyVault;
  ledger: UsageLedger;
  transport?: Transport;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  random?: () => number;
  retries?: number;
  breakerThreshold?: number;
  breakerCooldownMs?: number;
}

const DEFAULT_CHAIN = "openai:gpt-4.1-mini,anthropic:claude-sonnet-4-5,ollama:llama3.2";
const MAX_PROMPT_CHARS = 200_000;

export class LLMGateway {
  private readonly transport: Transport;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly random: () => number;
  private readonly retries: number;
  readonly breaker: CircuitBreaker;

  constructor(private readonly options: GatewayOptions) {
    this.transport = options.transport ?? fetchTransport;
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.random = options.random ?? Math.random;
    this.retries = options.retries ?? 2;
    this.breaker = new CircuitBreaker(
      options.breakerThreshold ?? 3,
      options.breakerCooldownMs ?? 30_000,
      options.now,
    );
  }

  providers(kind?: ProviderKind): Provider[] {
    return CATALOG.filter((provider) => !kind || provider.kind === kind);
  }

  async discoverModels(providerId: string, refresh = true, timeoutMs = 8000): Promise<Discovery> {
    const provider = providerById(providerId);
    if (!refresh) return { provider: providerId, models: provider.models, source: "curated", error: "" };
    const key = provider.kind === "local" ? undefined : this.options.vault.get(providerId);
    const headers = headersFor(provider, key);
    let url = joinUrl(provider.baseUrl, "models");
    if (provider.wire === "ollama") url = joinUrl(provider.baseUrl, "api/tags");
    if (provider.wire === "google" && key) url += `?key=${key}`;
    const { status, body } = await this.transport("GET", url, headers, undefined, timeoutMs);
    if (status === 200) {
      const models = parseModels(body);
      if (models.length) return { provider: providerId, models, source: "live", error: "" };
    }
    return { provider: providerId, models: provider.models, source: "curated", error: `HTTP ${status}` };
  }

  private async attempt(provider: Provider, model: string, key: string | undefined, prompt: string, maxTokens: number, timeoutMs: number) {
    const { url, headers, payload } = chatRequest(provider, model, key, prompt, maxTokens);
    const slept: number[] = [];
    let status = 0;
    let body: unknown = {};
    for (let attempt = 0; attempt <= this.retries; attempt += 1) {
      ({ status, body } = await this.transport("POST", url, headers, payload, timeoutMs));
      if (status !== 429 && status < 500) break;
      if (attempt < this.retries) {
        const base = Math.min(8, 2 ** attempt) * 1000;
        const delay = base * (0.5 + this.random());
        slept.push(delay);
        await this.sleep(delay);
      }
    }
    return { status, body, slept };
  }

  async ask(
    prompt: string,
    options: { chain?: string; maxTokens?: number; offline?: boolean; context?: string; timeoutMs?: number } = {},
  ): Promise<Answer> {
    if (!prompt.trim() && !options.context) throw new GatewayError("prompt is empty");
    const fullPrompt = options.context
      ? `${prompt}\n\nContext:\n${options.context.slice(0, MAX_PROMPT_CHARS)}`
      : prompt;
    if (options.offline) {
      const answer: Answer = {
        text: offlineAnswer(prompt, options.context),
        provider: "offline",
        model: "deterministic",
        mode: "offline-deterministic",
        attempts: [],
        tokens: {},
        latencyMs: 0,
      };
      this.options.ledger.record({ provider: "offline", model: "deterministic", status: "offline", mode: "offline-deterministic" });
      return answer;
    }
    const items = parseChain(options.chain ?? process.env.LLM_CHAIN ?? DEFAULT_CHAIN);
    const attempts: Record<string, unknown>[] = [];
    for (const item of items) {
      const provider = providerById(item.provider);
      if (!this.breaker.allow(provider.id)) {
        attempts.push({ provider: provider.id, model: item.model, status: "circuit-open" });
        this.options.ledger.record({ provider: provider.id, model: item.model, status: "circuit-open", mode: "live" });
        continue;
      }
      const key = provider.kind === "local" ? undefined : this.options.vault.get(provider.id);
      if (provider.kind !== "local" && !key && provider.env) {
        attempts.push({ provider: provider.id, model: item.model, status: "no-key", error: `set ${provider.env}` });
        this.options.ledger.record({ provider: provider.id, model: item.model, status: "no-key", mode: "live" });
        this.breaker.failure(provider.id);
        continue;
      }
      const started = performance.now();
      let status = 0;
      let body: unknown = {};
      let slept: number[] = [];
      try {
        ({ status, body, slept } = await this.attempt(provider, item.model, key, fullPrompt, options.maxTokens ?? 512, options.timeoutMs ?? 60_000));
      } catch (error) {
        body = { error: (error as Error).message };
      }
      const latency = performance.now() - started;
      if (status === 200) {
        const { text, tokens } = parseAnswer(provider, body);
        if (text.trim()) {
          this.breaker.success(provider.id);
          attempts.push({ provider: provider.id, model: item.model, status: "ok", latency_ms: Math.round(latency), retries_slept: slept });
          this.options.ledger.record({
            provider: provider.id,
            model: item.model,
            status: "ok",
            mode: "live",
            latency_ms: Math.round(latency),
            ...(tokens.prompt !== undefined ? { prompt_tokens: tokens.prompt } : {}),
            ...(tokens.completion !== undefined ? { completion_tokens: tokens.completion } : {}),
          });
          return { text, provider: provider.id, model: item.model, mode: "live", attempts, tokens, latencyMs: latency };
        }
      }
      this.breaker.failure(provider.id);
      const error = status === 200 ? "empty completion" : `HTTP ${status}`;
      attempts.push({ provider: provider.id, model: item.model, status: "error", error, detail: JSON.stringify(body).slice(0, 200), retries_slept: slept });
      this.options.ledger.record({ provider: provider.id, model: item.model, status: "error", mode: "live", error, latency_ms: Math.round(latency) });
    }
    if (options.context !== undefined || process.env.LLM_OFFLINE) {
      this.options.ledger.record({ provider: "offline", model: "deterministic", status: "offline", mode: "offline-deterministic" });
      return {
        text: offlineAnswer(prompt, options.context),
        provider: "offline",
        model: "deterministic",
        mode: "offline-deterministic",
        attempts,
        tokens: {},
        latencyMs: 0,
      };
    }
    throw new GatewayError(`no provider answered: ${JSON.stringify(attempts)}`);
  }
}

// --------------------------------------------------------------------- CLI

function defaultVaultPath(): string {
  return process.env.LLM_VAULT_PATH ?? path.join(homedir(), ".mcp-a2a-gateway", "llm-vault.json");
}

function parseArgs(argv: string[]): { values: Record<string, string | true>; positionals: string[] } {
  const values: Record<string, string | true> = {};
  const positionals: string[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]!;
    if (arg.startsWith("--")) {
      const next = argv[index + 1];
      if (next !== undefined && !next.startsWith("--")) {
        values[arg.slice(2)] = next;
        index += 1;
      } else {
        values[arg.slice(2)] = true;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { values, positionals };
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8").trim();
}

export async function runLlmCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  const vaultPath = process.env.LLM_VAULT_PATH ?? defaultVaultPath();
  const ledgerPath = process.env.LLM_LEDGER_PATH ?? path.join(path.dirname(vaultPath), "llm-usage.jsonl");
  const vault = new KeyVault(vaultPath);
  const gateway = new LLMGateway({ vault, ledger: new UsageLedger(ledgerPath) });
  switch (command) {
    case "providers": {
      const { values } = parseArgs(rest);
      const kind = typeof values.kind === "string" ? values.kind : undefined;
      const selected = gateway.providers(kind as ProviderKind | undefined);
      if (values.json) {
        console.log(JSON.stringify({ count: selected.length, providers: selected }, null, 2));
      } else {
        for (const provider of selected) {
          console.log(`${provider.id.padEnd(16)} ${provider.kind.padEnd(7)} ${provider.label}${provider.env ? `  [${provider.env}]` : ""}`);
        }
        console.log(`\n${selected.length} providers. ${CATALOG.length} in catalog.`);
      }
      return 0;
    }
    case "models": {
      const { values, positionals } = parseArgs(rest);
      const provider = positionals[0];
      if (!provider) throw new GatewayError("usage: llm models <provider> [--offline] [--json]");
      const discovery = await gateway.discoverModels(provider, !values.offline);
      if (values.json) console.log(JSON.stringify(discovery, null, 2));
      else {
        console.log(`${discovery.provider}: ${discovery.models.length} models (${discovery.source}${discovery.error ? `, ${discovery.error}` : ""})`);
        for (const model of discovery.models) console.log(`  ${model}`);
      }
      return discovery.models.length ? 0 : 1;
    }
    case "vault": {
      const [action, provider] = rest;
      if (action === "set") {
        if (!provider) throw new GatewayError("usage: llm vault set <provider> [--key-env NAME]");
        const { values } = parseArgs(rest.slice(1));
        const key = typeof values["key-env"] === "string"
          ? process.env[values["key-env"] as string]
          : (await readStdin());
        if (!key) throw new GatewayError(`no key supplied; pipe it on stdin or use --key-env`);
        vault.set(provider, key);
        console.log(`stored ${provider} key (AES-256-GCM, fingerprint ****${key.slice(-4)})`);
        return 0;
      }
      if (action === "list") {
        const ids = vault.providers();
        console.log(ids.length ? ids.join("\n") : "vault is empty");
        return 0;
      }
      if (action === "remove") {
        if (!provider) throw new GatewayError("usage: llm vault remove <provider>");
        const removed = vault.remove(provider);
        console.log(removed ? "removed" : "no such provider");
        return removed ? 0 : 1;
      }
      throw new GatewayError("usage: llm vault {set|list|remove}");
    }
    case "ask": {
      const { values, positionals } = parseArgs(rest);
      const prompt = positionals.join(" ").trim();
      const context = typeof values.file === "string"
        ? readFileSync(values.file, "utf8")
        : undefined;
      const askOptions: { chain?: string; maxTokens: number; offline: boolean; context?: string } = {
        maxTokens: typeof values["max-tokens"] === "string" ? Number(values["max-tokens"]) : 512,
        offline: Boolean(values.offline),
      };
      if (typeof values.chain === "string") askOptions.chain = values.chain;
      if (context !== undefined) askOptions.context = context;
      const answer = await gateway.ask(prompt, askOptions);
      if (values.json) console.log(JSON.stringify(answer, null, 2));
      else {
        console.log(answer.text);
        console.error(`\n[${answer.mode} | ${answer.provider}:${answer.model}]`);
      }
      return 0;
    }
    case "usage": {
      const { values } = parseArgs(rest);
      const rows = new UsageLedger(ledgerPath).tail(typeof values.limit === "string" ? Number(values.limit) : 20);
      if (values.json) console.log(JSON.stringify(rows, null, 2));
      else for (const row of rows) console.log(`${row.ts ?? "?"} ${row.provider.padEnd(14)} ${row.model.padEnd(22)} ${row.status}`);
      return 0;
    }
    default:
      console.log("usage: mcp-a2a-gateway llm {providers|models|vault|ask|usage} ...");
      return 2;
  }
}

export function fingerprint(key: string): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 12);
}
