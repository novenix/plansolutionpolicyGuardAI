import os
import json
import urllib.request
import urllib.error
from typing import Optional
from ports.llm_port import LLMClientPort

class GeminiLLMAdapter(LLMClientPort):
    """Adaptador secundario para comunicarse con la API de Google Gemini utilizando llamadas HTTPS estándar."""
    
    def __init__(self, api_key: Optional[str] = None) -> None:
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not self.api_key:
            raise ValueError("GEMINI_API_KEY no está configurada en las variables de entorno ni se pasó como argumento.")
            
    def query(self, prompt: str) -> str:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={self.api_key}"
        headers = {"Content-Type": "application/json"}
        
        # Exigimos la respuesta formateada como JSON nativo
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
            raise RuntimeError(f"Fallo de conexión o red con la API de Gemini: {str(e)}")
        except (KeyError, IndexError, json.JSONDecodeError) as e:
            raise RuntimeError(f"Respuesta con estructura inesperada de la API de Gemini: {str(e)}")
