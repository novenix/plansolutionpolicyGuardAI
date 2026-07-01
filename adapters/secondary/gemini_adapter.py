import os
import json
import urllib.request
import urllib.error
from typing import Optional
from ports.llm_port import LLMClientPort

class GeminiLLMAdapter(LLMClientPort):
    """Secondary adapter to communicate with the Google Gemini API using standard HTTPS calls."""
    
    def __init__(self, api_key: Optional[str] = None) -> None:
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("GEMINI_API_KEY is not configured in environment variables nor passed as an argument.")
            
    def query(self, prompt: str) -> str:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={self.api_key}"
        headers = {"Content-Type": "application/json"}
        
        # Enforce JSON format in response
        data = {
            "contents": [{
                "parts": [{"text": prompt}]
            }],
            "generationConfig": {
                "responseMimeType": "application/json"
            }
        }
        
        req = urllib.request.Request(
            url, 
            data=json.dumps(data).encode("utf-8"), 
            headers=headers, 
            method="POST"
        )
        
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                res_body = json.loads(response.read().decode("utf-8"))
                text_response = res_body["candidates"][0]["content"]["parts"][0]["text"]
                return text_response.strip()
        except urllib.error.URLError as e:
            raise RuntimeError(f"Network or connection failure with Gemini API: {str(e)}")
        except (KeyError, IndexError, json.JSONDecodeError) as e:
            raise RuntimeError(f"Unexpected structure in Gemini API response: {str(e)}")
