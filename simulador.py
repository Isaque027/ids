"""
simulador.py — Gerador de tráfego para o projeto IDS.

Executa cinco cenários:
    1. Comunicação normal TCP, UDP e HTTP.
    2. Envio de evento suspeito via TCP.
    3. Rajada de mensagens UDP.
    4. Requisições HTTP com respostas 403.
    5. Envio de credenciais fictícias via HTTP sem criptografia.

Pré-requisito:
    Executar servidor.py em outro terminal.

Execução:
    python3 simulador.py
"""

import socket
import http.client
from datetime import datetime
from urllib.parse import urlencode
import time


# CONFIGURAÇÕES

ENDERECO = "127.0.0.1"

PORTA_HTTP = 8000
PORTA_TCP = 9000
PORTA_UDP = 9001

TIMEOUT = 3


# FUNÇÕES AUXILIARES

def horario():
    """Retorna o horário atual formatado."""

    return datetime.now().strftime("%H:%M:%S")


def iniciar_cenario(numero, descricao):
    """Informa o início de um cenário."""

    print(f"\n[{horario()}] INÍCIO DO CENÁRIO {numero}: {descricao}")


def finalizar_cenario(numero):
    """Informa o encerramento de um cenário."""

    print(f"[{horario()}] FIM DO CENÁRIO {numero}")


def executar_cenario(numero, descricao, funcao):
    """Executa um cenário e trata possíveis erros."""

    iniciar_cenario(numero, descricao)

    try:
        funcao()

    except (OSError, TimeoutError, http.client.HTTPException) as erro:
        print(f"[ERRO] Não foi possível concluir o cenário: {erro}")

    except Exception as erro:
        print(f"[ERRO] Erro inesperado: {erro}")

    finally:
        finalizar_cenario(numero)


# COMUNICAÇÃO TCP

def enviar_tcp(mensagem):
    """Conecta ao servidor TCP e envia uma mensagem."""

    with socket.create_connection(
        (ENDERECO, PORTA_TCP),
        timeout=TIMEOUT
    ) as cliente:

        cliente.sendall(mensagem.encode("utf-8"))

        resposta = cliente.recv(4096)

        print(f"[TCP] Resposta: {resposta.decode('utf-8', errors='replace').strip()}")


# COMUNICAÇÃO UDP

def enviar_udp(mensagem):
    """Envia um datagrama UDP ao servidor."""

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cliente:

        cliente.settimeout(TIMEOUT)

        cliente.sendto(
            mensagem.encode("utf-8"),
            (ENDERECO, PORTA_UDP)
        )

        resposta, _ = cliente.recvfrom(4096)

        print(f"[UDP] Resposta: {resposta.decode('utf-8', errors='replace').strip()}")


# COMUNICAÇÃO HTTP

def requisicao_http(metodo, caminho, dados=None):
    """Realiza uma requisição HTTP ao servidor."""

    cliente = http.client.HTTPConnection(
        ENDERECO,
        PORTA_HTTP,
        timeout=TIMEOUT
    )

    try:
        headers = {}

        if dados is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        cliente.request(
            metodo,
            caminho,
            body=dados,
            headers=headers
        )

        resposta = cliente.getresponse()

        status = resposta.status

        # Consome o corpo para concluir a leitura da resposta.
        resposta.read()

        print(f"[HTTP] {metodo} {caminho} -> Status {status}")

        return status

    finally:
        cliente.close()


# CENÁRIO 1 — COMUNICAÇÃO NORMAL

def cenario_normal():

    enviar_tcp("Mensagem TCP de teste")

    enviar_udp("Mensagem UDP de teste")

    requisicao_http("GET", "/recurso.txt")


# CENÁRIO 2 — EVENTO SUSPEITO

def cenario_suspeito():

    enviar_tcp("EVENTO_SUSPEITO")


# CENÁRIO 3 — RAJADA UDP

def cenario_rajada_udp():

    quantidade = 12

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cliente:

        cliente.settimeout(TIMEOUT)

        inicio = time.monotonic()

        for numero in range(1, quantidade + 1):

            mensagem = f"MENSAGEM_UDP_RAJADA_{numero}"

            cliente.sendto(
                mensagem.encode("utf-8"),
                (ENDERECO, PORTA_UDP)
            )

        duracao = time.monotonic() - inicio

    print(f"[UDP] Mensagens enviadas: {quantidade}")
    print(f"[UDP] Destino: {ENDERECO}:{PORTA_UDP}")
    print(f"[UDP] Tempo de envio: {duracao:.4f} segundos")


# CENÁRIO 4 — REQUISIÇÕES HTTP 403

def cenario_http_403():

    quantidade = 3

    for numero in range(1, quantidade + 1):

        status = requisicao_http("GET", "/admin")

        print(f"[HTTP] Requisição {numero}/{quantidade}: status {status}")


# CENÁRIO 5 — CREDENCIAIS EM TEXTO CLARO

def cenario_credenciais():

    dados = urlencode({
        "usuario": "aluno",
        "senha": "teste123"
    })

    status = requisicao_http(
        "POST",
        "/login",
        dados
    )

    print(f"[HTTP] Envio de credenciais fictícias concluído. Status: {status}")


# EXECUÇÃO DOS CENÁRIOS

def main():

    print("\n========== SIMULADOR DE TRÁFEGO IDS ==========")
    print(f"Destino: {ENDERECO}")
    print(f"Servidor HTTP: {PORTA_HTTP}")
    print(f"Servidor TCP:  {PORTA_TCP}")
    print(f"Servidor UDP:  {PORTA_UDP}")

    executar_cenario(
        1,
        "Comunicação normal",
        cenario_normal
    )

    executar_cenario(
        2,
        "Evento suspeito via TCP",
        cenario_suspeito
    )

    executar_cenario(
        3,
        "Rajada de mensagens UDP",
        cenario_rajada_udp
    )

    executar_cenario(
        4,
        "Múltiplas requisições HTTP com resposta 403",
        cenario_http_403
    )

    executar_cenario(
        5,
        "Envio de credenciais fictícias em texto claro",
        cenario_credenciais
    )

    print("\n========== SIMULAÇÃO FINALIZADA ==========\n")


if __name__ == "__main__":
    main()