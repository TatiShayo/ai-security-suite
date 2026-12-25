# Running Abliterated Cybersecurity LLMs on Free Colab / Kaggle

> **Disclaimer:** For authorized defensive security research, local lab testing, and CTFs only.

## 1. Model Selection by Free Tier
- **Google Colab Free (1x T4, 15 GB VRAM):**
  - Fast agent loops & ARTEX/redteam-ai: `Qwen3-14B-abliterated` (`Q4_K_M` / `Q5_K_M`)
  - Deeper cyber reasoning: `Qwen3.8-27B-abliterated-cyber` (`IQ4_NL` with partial CPU offload)
- **Kaggle Free (2x T4, 30 GB VRAM):**
  - Offense & Defense fine-tune: `Seneca-Cybersecurity-LLM-x-QwQ-32B` (`Q4_K_M`)
  - General abliterated reasoning: `huihui-ai/Qwen3-32B-abliterated` (`Q4_K_M`)

## 2. Expose as OpenAI-Compatible Endpoint (Colab/Kaggle Cell)
```bash
# Install llama.cpp / Ollama or llama-cpp-python[server]
pip install "llama-cpp-python[server]" huggingface_hub
python -m llama_cpp.server --hf_model_repo_id huihui-ai/Qwen3-14B-abliterated --model "*Q4_K_M.gguf" --n_gpu_layers -1 --host 0.0.0.0 --port 8000
```

## 3. Connect to This Suite & ARTEX
Point `LLM_BASE_URL` (for `zero-trust-rag-lab`) or ARTEX's OpenAI-compatible provider config to your tunneled endpoint (`http://<tunnel>/v1`) while keeping all attack targets strictly scoped to `127.0.0.1` / local Docker lab containers.
