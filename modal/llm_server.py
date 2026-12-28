"""An open model served on Modal with vLLM, speaking the OpenAI chat API, so CRASHTEST's attacker and judge run
without free-tier rate limits. Used by the arena workflow when attacker_model is 'modal'.

    modal deploy modal/llm_server.py     # prints the URL
    modal app stop crashtest-llm         # always stopped at the end of a workflow run

The endpoint is reachable on the internet but answers only with the API key given at deploy time (CT_LLM_KEY,
derived by the workflow from the Modal token). Model: Qwen2.5-7B-Instruct by default; CT_MODAL_MODEL=Qwen/Qwen2.5-32B-Instruct-AWQ for a stronger sparring
partner (4-bit, fits the same L40S GPU). Both Apache-2.0.
"""
import os
import subprocess

import modal

MODEL = os.environ.get("CT_MODAL_MODEL", "Qwen/Qwen2.5-7B-Instruct")
GPU = os.environ.get("CT_MODAL_GPU", "L40S")
SERVED_NAME = "crashtest-llm"
PORT = 8000
MINUTES = 60

image = (
    modal.Image.from_registry("nvidia/cuda:12.9.0-devel-ubuntu22.04", add_python="3.12")
    .entrypoint([])
    .uv_pip_install("vllm==0.21.0", "transformers==5.8.1")
    .env({"HF_XET_HIGH_PERFORMANCE": "1", "CT_MODAL_MODEL": MODEL,
          # the key is given at deploy time by tools/modal_up.sh (derived from the Modal token, never printed)
          "LLM_KEY": os.environ.get("CT_LLM_KEY", "")})
)
hf_cache = modal.Volume.from_name("crashtest-hf-cache", create_if_missing=True)
vllm_cache = modal.Volume.from_name("crashtest-vllm-cache", create_if_missing=True)

app = modal.App("crashtest-llm")


@app.server(
    image=image,
    gpu=GPU,
    scaledown_window=5 * MINUTES,        # shut the GPU down soon after the last request
    startup_timeout=15 * MINUTES,
    volumes={"/root/.cache/huggingface": hf_cache, "/root/.cache/vllm": vllm_cache},
    port=PORT,
    target_concurrency=32,
    unauthenticated=True,                # Modal-level auth off; vLLM checks the API key on every request
)
class Server:
    @modal.enter()
    def start(self):
        if not os.environ.get("LLM_KEY"):
            raise RuntimeError("no API key: deploy with tools/modal_up.sh")
        cmd = ["vllm", "serve", MODEL, "--served-model-name", SERVED_NAME, "--host", "0.0.0.0", "--port", str(PORT),
               "--api-key", os.environ["LLM_KEY"], "--max-model-len", "32768", "--gpu-memory-utilization", "0.90"]
        self.process = subprocess.Popen(cmd)

    @modal.exit()
    def stop(self):
        self.process.terminate()
