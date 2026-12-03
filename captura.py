from scapy.all import sniff, conf, PcapWriter
from datetime import datetime
import time

# Configurações
INTERFACE = conf.loopback_name
DURACAO = 30
ARQUIVO = "captura.pcap"

contador = 0
ultimo = None
gravador = None


def analisar(pacote):
    global contador, ultimo

    dados_pacote = bytes(pacote)

    if dados_pacote == ultimo:
        return

    ultimo = dados_pacote
    gravador.write(pacote)
    contador += 1

    print(
        f"[{contador:04d}] Pacote capturado | "
        f"tamanho={len(pacote)} bytes"
    )


def main():
    global gravador

    gravador = PcapWriter(ARQUIVO, append=False, sync=True)

    inicio = datetime.now().astimezone()
    inicio_contagem = time.monotonic()

    print("\n========== CAPTURA DE PACOTES ==========")
    print(f"Interface: {INTERFACE}")
    print(f"Duração: {DURACAO} segundos")
    print(f"Início: {inicio.strftime('%d/%m/%Y %H:%M:%S')}")
    print(f"Arquivo: {ARQUIVO}")
    print("\nAguardando pacotes...\n")

    try:
        sniff(
            iface=INTERFACE,
            prn=analisar,
            store=False,
            timeout=DURACAO
        )
    except KeyboardInterrupt:
        print("\nCaptura interrompida pelo usuário.")
    finally:
        fim = datetime.now().astimezone()
        duracao_real = time.monotonic() - inicio_contagem

        gravador.close()

        print("\n========== RESUMO DA CAPTURA ==========")
        print(f"Interface utilizada: {INTERFACE}")
        print(f"Pacotes capturados: {contador}")
        print(f"Início: {inicio.strftime('%d/%m/%Y %H:%M:%S')}")
        print(f"Fim: {fim.strftime('%d/%m/%Y %H:%M:%S')}")
        print(f"Duração real: {duracao_real:.2f} segundos")
        print(f"Arquivo salvo: {ARQUIVO}")


if __name__ == "__main__":
    main()