"""
cliente.py — Pede um arquivo ao servidor, como um navegador faria.

Executar:  python cliente.py
           python cliente.py outro_arquivo.txt
"""

import sys
from urllib.request import urlopen
from urllib.error import HTTPError, URLError

arquivo = sys.argv[1] if len(sys.argv) > 1 else "recurso.txt"
url = f"http://127.0.0.1:8000/{arquivo}"

print("Pedindo:", url)
try:
    with urlopen(url, timeout=5) as resposta:
        print("Resposta do servidor:", resposta.status, resposta.reason)
        print("Conteúdo recebido:")
        print(resposta.read().decode("utf-8"))
except HTTPError as erro:          # o servidor respondeu, mas com erro (ex.: 404)
    print("O servidor respondeu com erro:", erro.code, erro.reason)
except URLError as erro:           # nem houve resposta HTTP (ex.: servidor desligado)
    print("Não foi possível conectar:", erro.reason)
