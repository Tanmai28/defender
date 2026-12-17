# Vertex AI: how the SOC reaches its models

From the attacker team's handover of 2026-12-17, rewritten for this application and tested here the same day. The project's id, the service
account's name and the path of the key are left out on purpose: they are account details, and this file goes to GitHub.

## Set it up

1. Keep the service-account key file (JSON) **outside this folder**. Whoever has it can spend on the project: never print, commit or send it.
2. In `.env`:

   ```
   VERTEX_KEY_FILE=C:\path\to\the-key.json
   LLM_MODELS=claude-sonnet-4-6,deepseek-ai/deepseek-v4.1-flash-maas
   LLM_REVIEWER_MODELS=zai-org/glm-5.2-maas
   LLM_LOOKUP_MODELS=gemini-3.5-flash-lite
   ```

   Replace lines with the same names that are already there: the first one in the file counts. `VERTEX_KEY_FILE` wins over `LLM_BASE_URL`
   and `LLM_API_KEY`. The Reviewer is then of another family than the agents, so no model approves its own work.
3. `python -m soc_factory check` makes a few small requests and says which models work. Then start the application.

Nothing has to be installed. The project id is read from the key file.

## The models

Tested on 2026-12-17, each through the SOC's own code: use a tool, read its result, answer in the required format.

| Model in `.env` | Region | Reached through | Result |
|---|---|---|---|
| `claude-sonnet-4-6` | us-east5 | Anthropic's SDK (`AnthropicVertex`) | works; the most capable of the five |
| `zai-org/glm-5.2-maas` | global | OpenAI-style address | works |
| `deepseek-ai/deepseek-v4.1-flash-maas` | global | OpenAI-style address | works; fast |
| `gemini-3.5-flash-lite` | global | OpenAI-style address | works; fastest |
| `openai/gpt-oss-120b-maas` | us-central1 | OpenAI-style address | works |

The long names of Google's SDK (`publishers/zai-org/models/glm-5.2-maas`) are understood too. The handover says that the Claude Opus and Fable
models have no quota in this project (error 429), and advises against `gemini-4-*`. Neither was tried here.

## How it works

- **Signing in** (`soc_factory/vertex.py`): the key file signs a short request on this computer; Google answers with a token that lasts an
  hour; the token is kept in memory and replaced five minutes before it ends. Only the token is sent with requests.
- **Claude:** `POST https://us-east5-aiplatform.googleapis.com/v1/projects/{project}/locations/us-east5/publishers/anthropic/models/{model}:streamRawPredict`.
- **The others:** `POST https://{host}/v1/projects/{project}/locations/{region}/endpoints/openapi/chat/completions`, where the host is
  `aiplatform.googleapis.com` for `global` and `{region}-aiplatform.googleapis.com` otherwise. The handover reaches Gemini, GLM and DeepSeek
  through the `google-genai` SDK; the OpenAI-style address serves them as well and needs no further package.
- **When a model fails,** the next in the list carries on the same conversation, also between Claude and the others. Tools that ran are
  not run again.

## Good to know

- The region is fixed for each model (`address` in `vertex.py`). A wrong one gives error 400 or 404.
- Gemini refuses its own tool calls unless their `thought_signature` comes back with them. `llm.py` sends it back.
- The handover switches Google's safety filters off, for attack payloads. The defender does not need that and leaves them on.
- The attacker uses the same project, so both share its quota and its bill.
- What the agents read (events, alerts, addresses, account names) goes to these models, as with any provider.
