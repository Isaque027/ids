"""
servidor.py — Servidor de testes para o monitor de tráfego IDS.

Serviços:
    HTTP: 127.0.0.1:8000
    TCP:  127.0.0.1:9000
    UDP:  127.0.0.1:9001

Executar: python servidor.py
Parar: Ctrl+C
"""

from http.server import HTTPServer, SimpleHTTPRequestHandler
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs
import socketserver
import threading


# CONFIGURAÇÕES


ENDERECO = "127.0.0.1"

PORTA_HTTP = 8000
PORTA_TCP = 9000
PORTA_UDP = 9001

PASTA = Path(__file__).parent / "publico"

PASTA.mkdir(exist_ok=True)

arquivo = PASTA / "recurso.txt"

if not arquivo.exists():
    arquivo.write_text(
        "Mapa do TESOURO da turma de Redes II\n"
        "Recurso disponibilizado pelo servidor HTTP local.\n",
        encoding="utf-8",
    )


# SERVIDOR HTTP

class IDSRequestHandler(SimpleHTTPRequestHandler):

    def do_GET(self):
        """Trata requisições HTTP GET."""

        if self.path == "/admin":
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"Acesso negado\n")

        else:
            super().do_GET()

    def do_POST(self):
        """Trata requisições HTTP POST."""

        if self.path != "/login":
            self.send_error(404, "Rota nao encontrada")
            return

        try:
            tamanho = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_error(400, "Content-Length invalido")
            return

        if tamanho <= 0 or tamanho > 4096:
            self.send_error(400, "Tamanho da requisicao invalido")
            return

        dados = self.rfile.read(tamanho)

        campos = parse_qs(
            dados.decode("utf-8", errors="replace")
        )

        usuario = campos.get("usuario", [""])[0]
        senha = campos.get("senha", [""])[0]

        if not usuario or not senha:
            self.send_error(400, "Usuario e senha sao obrigatorios")
            return

        # Não exibe nem armazena a senha.
        print(f"[HTTP POST] Credenciais recebidas para usuario: {usuario}")

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Dados recebidos com sucesso\n")


# SERVIDOR TCP

class TCPHandler(socketserver.BaseRequestHandler):

    def handle(self):
        """Recebe mensagens TCP dos clientes."""

        dados = self.request.recv(4096)

        if not dados:
            return

        mensagem = dados.decode("utf-8", errors="replace")

        print(
            f"[TCP] {self.client_address[0]}:"
            f"{self.client_address[1]} -> {mensagem.strip()}"
        )

        resposta = b"Mensagem TCP recebida\n"

        self.request.sendall(resposta)


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# SERVIDOR UDP

class UDPHandler(socketserver.BaseRequestHandler):

    def handle(self):
        """Recebe datagramas UDP dos clientes."""

        dados, socket_servidor = self.request

        mensagem = dados.decode("utf-8", errors="replace")

        print(
            f"[UDP] {self.client_address[0]}:"
            f"{self.client_address[1]} -> {mensagem.strip()}"
        )

        resposta = b"Datagrama UDP recebido"

        socket_servidor.sendto(
            resposta,
            self.client_address
        )


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


# INICIALIZAÇÃO DOS SERVIDORES

servidor_http = HTTPServer(
    (ENDERECO, PORTA_HTTP),
    partial(IDSRequestHandler, directory=str(PASTA))
)

servidor_tcp = TCPServer(
    (ENDERECO, PORTA_TCP),
    TCPHandler
)

servidor_udp = UDPServer(
    (ENDERECO, PORTA_UDP),
    UDPHandler
)


# TCP e UDP precisam funcionar simultaneamente ao HTTP.
thread_tcp = threading.Thread(
    target=servidor_tcp.serve_forever,
    daemon=True
)

thread_udp = threading.Thread(
    target=servidor_udp.serve_forever,
    daemon=True
)

thread_tcp.start()
thread_udp.start()


print("\n========== IDS - SERVIDORES INICIADOS ==========")
print(f"HTTP: http://{ENDERECO}:{PORTA_HTTP}/")
print(f"TCP:  {ENDERECO}:{PORTA_TCP}")
print(f"UDP:  {ENDERECO}:{PORTA_UDP}")
print(f"Diretorio publico: {PASTA}")
print("Aguardando comunicacoes...\n")


try:
    servidor_http.serve_forever()

except KeyboardInterrupt:
    print("\nEncerrando servidores...")

finally:
    servidor_http.server_close()

    servidor_tcp.shutdown()
    servidor_tcp.server_close()

    servidor_udp.shutdown()
    servidor_udp.server_close()

    print("Todos os servidores foram encerrados.")