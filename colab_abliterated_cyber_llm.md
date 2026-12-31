# Running Abliterated Cybersecurity LLMs on Free Colab / Kaggle

> **Disclaimer:** For authorized defensive security research, local lab testing, and CTFs only.

## 1. Model Selection by Free Tier
- **Google Colab Free (1x T4, 15 GB VRAM):**
  - Fast agent loops & ARTEX/redteam-ai: `bartowski/huihui-ai_Qwen3-14B-abliterated-GGUF` (`huihui-ai_Qwen3-14B-abliterated-Q4_K_M.gguf` — verified on Hugging Face API)
- **Kaggle Free (2x T4, 30 GB VRAM):**
  - Larger general abliterated reasoning: `huihui-ai/Qwen3-32B-abliterated` (safetensors repo verified on Hugging Face API; use a GGUF quant repo for `llama_cpp.server`)

## 2. Expose as OpenAI-Compatible Endpoint (Colab/Kaggle Cell)
> **Never tunnel a model server without a key.** A public tunnel URL is reachable by anyone who finds it, and they get your GPU and an uncensored model. Bind to loopback, require an API key and close the tunnel when you finish.

```bash
%%bash
# Without CMAKE_ARGS the build is CPU-only and --n_gpu_layers does nothing.
CMAKE_ARGS="-DGGML_CUDA=on" pip install "llama-cpp-python[server]" huggingface_hub
export LLM_API_KEY=$(openssl rand -hex 32)
echo "API key for your client: $LLM_API_KEY"
# In the background, so later cells can still run.
nohup python -m llama_cpp.server --hf_model_repo_id bartowski/huihui-ai_Qwen3-14B-abliterated-GGUF --model "*Q4_K_M.gguf" --n_gpu_layers -1 --host 127.0.0.1 --port 8000 --api_key "$LLM_API_KEY" > llama.log 2>&1 &
```

Run the tunnel client in a later cell and point it at `127.0.0.1:8000`. Check `llama.log` if it does not answer. The `bartowski/huihui-ai_Qwen3-14B-abliterated-GGUF` repo and its `Q4_K_M` file were verified against the Hugging Face API, but the Colab cell itself has not been executed on a Colab GPU runtime.

## 3. Connect to This Suite & ARTEX
Point `LLM_BASE_URL` (for `zero-trust-rag-lab`) or ARTEX's OpenAI-compatible provider config and `LLM_API_KEY` to your tunneled endpoint (`https://<tunnel>/v1`) and its key while keeping all attack targets strictly scoped to `127.0.0.1` / local Docker lab containers.
