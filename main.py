#!/usr/bin/env python3
"""
Verificador e gerador de senhas seguras.

Uso:
    python main.py --check "minha-senha"
    python main.py --generate --length 16
    python main.py --generate --length 20 --no-symbols
    python main.py                # modo interativo (a senha não aparece na tela)

Somente biblioteca padrão do Python. Nenhuma senha é salva ou enviada
para lugar nenhum — tudo acontece localmente, neste computador.
"""

import argparse
import getpass
import math
import re
import secrets
import string
import sys

# Senhas e padrões fracos mais comuns. Lista curta, só para alertar.
SENHAS_COMUNS = {
    "123456", "12345678", "123456789", "12345", "1234", "123", "000000",
    "senha", "password", "qwerty", "abc123", "admin", "administrador",
    "brasil", "flamengo", "corinthians", "palmeiras", "vasco", "santos",
    "joao", "maria", "jesus", "deus", "amor", "familia", "futebol",
    "111111", "123123", "654321", "987654321", "1q2w3e4r", "qwerty123",
}

PADROES_FRACOS = [
    (r"(.)\1{2,}", "caracteres repetidos em sequência (ex.: 'aaa' ou '111')"),
    (r"123|234|345|456|567|678|789|890", "sequência numérica (ex.: '123')"),
    (r"abc|bcd|cde|def|qwe|asd|zxc", "sequência de letras do teclado (ex.: 'abc', 'qwe')"),
    (r"(19|20)\d\d", "um ano (ex.: '1998', '2024')"),
]


def _contem(padrao, senha):
    return re.search(padrao, senha.lower()) is not None


def analisar_senha(senha):
    """Analisa uma senha e devolve um dicionário com o resultado."""
    tamanho = len(senha)
    tem_minuscula = any(c.islower() for c in senha)
    tem_maiuscula = any(c.isupper() for c in senha)
    tem_digito = any(c.isdigit() for c in senha)
    tem_simbolo = any(c in string.punctuation for c in senha)

    # Tamanho do conjunto de caracteres usados (para a entropia).
    pool = 0
    if tem_minuscula:
        pool += 26
    if tem_maiuscula:
        pool += 26
    if tem_digito:
        pool += 10
    if tem_simbolo:
        pool += len(string.punctuation)

    entropia = tamanho * math.log2(pool) if pool > 0 and tamanho > 0 else 0.0

    avisos = []
    sugestoes = []

    if senha.lower() in SENHAS_COMUNS:
        avisos.append("é uma das senhas mais comuns do mundo")
    for padrao, descricao in PADROES_FRACOS:
        if _contem(padrao, senha):
            avisos.append(f"contém {descricao}")

    # Pontuação: 0 a 100.
    pontos = 0
    pontos += min(tamanho, 20) * 2                    # até 40 pontos por tamanho
    pontos += 10 if tem_minuscula else 0
    pontos += 10 if tem_maiuscula else 0
    pontos += 10 if tem_digito else 0
    pontos += 10 if tem_simbolo else 0
    pontos += 20 if tamanho >= 12 else 0
    if avisos:
        pontos -= 25 * len(avisos)
    pontos = max(0, min(100, pontos))

    if pontos < 30:
        nivel = "Muito fraca"
    elif pontos < 50:
        nivel = "Fraca"
    elif pontos < 70:
        nivel = "Média"
    elif pontos < 90:
        nivel = "Forte"
    else:
        nivel = "Muito forte"

    if tamanho < 8:
        sugestoes.append("Use pelo menos 12 caracteres (o ideal é 16 ou mais).")
    elif tamanho < 12:
        sugestoes.append("Aumente para 12 caracteres ou mais.")
    if not tem_maiuscula:
        sugestoes.append("Adicione letras maiúsculas (A-Z).")
    if not tem_minuscula:
        sugestoes.append("Adicione letras minúsculas (a-z).")
    if not tem_digito:
        sugestoes.append("Adicione números (0-9).")
    if not tem_simbolo:
        sugestoes.append("Adicione símbolos (ex.: ! @ # $ %).")
    if avisos:
        sugestoes.append("Evite palavras, datas e sequências óbvias.")
    if not sugestoes:
        sugestoes.append("Boa senha! Continue usando uma senha única para cada serviço.")

    return {
        "senha": senha,
        "tamanho": tamanho,
        "pontos": pontos,
        "nivel": nivel,
        "entropia_bits": round(entropia, 1),
        "tempo_estimado": estimar_tempo_quebra(entropia),
        "tem_minuscula": tem_minuscula,
        "tem_maiuscula": tem_maiuscula,
        "tem_digito": tem_digito,
        "tem_simbolo": tem_simbolo,
        "avisos": avisos,
        "sugestoes": sugestoes,
    }


def estimar_tempo_quebra(entropia_bits):
    """Estima o tempo para quebrar por força bruta, em linguagem simples.

    Hipótese: um atacante testando 10 bilhões de senhas por segundo.
    É só uma estimativa didática — o tempo real depende do atacante.
    """
    if entropia_bits <= 0:
        return "imediato"
    tentativas = 2 ** entropia_bits
    segundos = tentativas / 10_000_000_000

    if segundos < 1:
        return "menos de 1 segundo"
    if segundos < 60:
        return f"cerca de {segundos:.0f} segundos"
    minutos = segundos / 60
    if minutos < 60:
        return f"cerca de {minutos:.0f} minutos"
    horas = minutos / 60
    if horas < 24:
        return f"cerca de {horas:.0f} horas"
    dias = horas / 24
    if dias < 365:
        return f"cerca de {dias:.0f} dias"
    anos = dias / 365
    if anos < 1_000:
        return f"cerca de {anos:.0f} anos"
    if anos < 1_000_000:
        return f"cerca de {anos:,.0f} anos".replace(",", ".")
    return "milhões de anos (na prática, inviável por força bruta)"


def gerar_senha(tamanho=16, maiusculas=True, minusculas=True,
               digitos=True, simbolos=True):
    """Gera uma senha forte e aleatória com o módulo secrets."""
    if tamanho < 4:
        raise ValueError("O tamanho mínimo é 4 caracteres.")
    alfabeto = ""
    obrigatorios = []
    if minusculas:
        alfabeto += string.ascii_lowercase
        obrigatorios.append(secrets.choice(string.ascii_lowercase))
    if maiusculas:
        alfabeto += string.ascii_uppercase
        obrigatorios.append(secrets.choice(string.ascii_uppercase))
    if digitos:
        alfabeto += string.digits
        obrigatorios.append(secrets.choice(string.digits))
    if simbolos:
        alfabeto += string.punctuation
        obrigatorios.append(secrets.choice(string.punctuation))
    if not alfabeto:
        raise ValueError("Ative pelo menos um tipo de caractere.")

    resto = [secrets.choice(alfabeto) for _ in range(tamanho - len(obrigatorios))]
    senha = obrigatorios + resto
    # Embaralha para os caracteres obrigatórios não ficarem sempre no início.
    for i in range(len(senha) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        senha[i], senha[j] = senha[j], senha[i]
    return "".join(senha)


def mostrar_resultado(resultado):
    """Imprime o resultado da análise em português, de forma legível."""
    print(f"\nSenha analisada: {'*' * resultado['tamanho']} ({resultado['tamanho']} caracteres)")
    print(f"Força: {resultado['nivel']} — {resultado['pontos']}/100")
    print(f"Entropia: {resultado['entropia_bits']} bits")
    print(f"Tempo estimado para quebrar por força bruta: {resultado['tempo_estimado']}")
    print("\nO que a senha tem:")
    print(f"  [{'x' if resultado['tem_minuscula'] else ' '}] letras minúsculas")
    print(f"  [{'x' if resultado['tem_maiuscula'] else ' '}] letras maiúsculas")
    print(f"  [{'x' if resultado['tem_digito'] else ' '}] números")
    print(f"  [{'x' if resultado['tem_simbolo'] else ' '}] símbolos")
    if resultado["avisos"]:
        print("\nAtenção:")
        for aviso in resultado["avisos"]:
            print(f"  ! A senha {aviso}.")
    print("\nSugestões:")
    for sugestao in resultado["sugestoes"]:
        print(f"  - {sugestao}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verificador e gerador de senhas seguras."
    )
    parser.add_argument("--check", metavar="SENHA",
                        help="verifica a força de uma senha")
    parser.add_argument("--generate", action="store_true",
                        help="gera uma senha forte e aleatória")
    parser.add_argument("--length", type=int, default=16,
                        help="tamanho da senha gerada (padrão: 16)")
    parser.add_argument("--no-symbols", action="store_true",
                        help="gera sem símbolos")
    parser.add_argument("--no-digits", action="store_true",
                        help="gera sem números")
    parser.add_argument("--no-uppercase", action="store_true",
                        help="gera sem letras maiúsculas")
    parser.add_argument("--no-lowercase", action="store_true",
                        help="gera sem letras minúsculas")
    args = parser.parse_args(argv)

    if args.generate:
        try:
            senha = gerar_senha(
                tamanho=args.length,
                maiusculas=not args.no_uppercase,
                minusculas=not args.no_lowercase,
                digitos=not args.no_digits,
                simbolos=not args.no_symbols,
            )
        except ValueError as erro:
            print(f"Erro: {erro}", file=sys.stderr)
            return 1
        print(f"\nSenha gerada ({args.length} caracteres): {senha}")
        mostrar_resultado(analisar_senha(senha))
        print("\nGuarde-a num gerenciador de senhas. Não a compartilhe.")
        return 0

    if args.check:
        mostrar_resultado(analisar_senha(args.check))
        return 0

    # Modo interativo: a senha digitada não aparece na tela.
    senha = getpass.getpass("Digite a senha para verificar (não aparece na tela): ")
    if not senha:
        print("Nenhuma senha digitada.", file=sys.stderr)
        return 1
    mostrar_resultado(analisar_senha(senha))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
