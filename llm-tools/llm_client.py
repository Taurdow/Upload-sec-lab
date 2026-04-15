import os
import requests
from typing import List, Dict


OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://192.168.198.1:11434")
LOCAL_LLM_MODEL = os.getenv("LOCAL_LLM_MODEL", "phi3:mini")


class OllamaClient:
    def __init__(self, base_url: str = None, model: str = None):
        self.base_url = base_url or OLLAMA_BASE_URL
        self.model = model or LOCAL_LLM_MODEL

    def chat(self, system_prompt: str, user_prompt: str) -> str:
        """
        用 Ollama Chat API 调用本地模型，返回单段文本回复。
        """
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
        }
        resp = requests.post(url, json=payload, timeout=600)
        resp.raise_for_status()
        data = resp.json()
        # Ollama chat 单轮结果在 message.content 里
        return data["message"]["content"]


def quick_test():
    client = OllamaClient()
    sys = "你是一名安全研究员助手，只讨论本地靶场和防御评估。"
    user = "用一句话介绍一下你自己。"
    print(client.chat(sys, user))


if __name__ == "__main__":
    quick_test()
