import math
import string


def calcular_espaco_busca(segredo: str) -> dict:
    if not segredo:
        raise ValueError("Informe uma senha ou PIN para avaliar.")

    tamanho = len(segredo)
    alfabeto = 0
    classes = []

    if segredo.isdigit():
        alfabeto = 10
        classes.append("pin_numerico")
    else:
        if any(c in string.ascii_lowercase for c in segredo):
            alfabeto += 26
            classes.append("minusculas")
        if any(c in string.ascii_uppercase for c in segredo):
            alfabeto += 26
            classes.append("maiusculas")
        if any(c in string.digits for c in segredo):
            alfabeto += 10
            classes.append("numeros")
        if any(c in string.punctuation for c in segredo):
            alfabeto += len(string.punctuation)
            classes.append("simbolos")

    combinacoes = alfabeto ** tamanho
    entropia_bits = round(tamanho * math.log2(max(2, alfabeto)), 2)

    return {
        "tamanho": tamanho,
        "classes": classes,
        "alfabeto": alfabeto,
        "combinacoes_possiveis": combinacoes,
        "entropia_bits": entropia_bits,
    }


def simular_forca_bruta_local(alvo: str, tentativas_por_seg: int = 100_000, limite_max: int = 250_000) -> dict:
    if tentativas_por_seg <= 0 or limite_max <= 0:
        raise ValueError("Tentativas por segundo e limite máximo devem ser maiores que zero.")

    info = calcular_espaco_busca(alvo)
    total = info["combinacoes_possiveis"]
    tetos_testados = min(total, limite_max)
    tempo_estimado_seg = round(total / tentativas_por_seg, 4)

    classificacao = "fraca"
    if info["entropia_bits"] >= 60:
        classificacao = "forte"
    elif info["entropia_bits"] >= 40:
        classificacao = "moderada"

    return {
        **info,
        "classificacao": classificacao,
        "tetos_testados_simulacao": tetos_testados,
        "tentativas_por_seg": tentativas_por_seg,
        "tempo_estimado_total_seg": tempo_estimado_seg,
    }
