def avaliar_politica_rede(
    criptografia: str,
    analise_segredo: dict,
    segredo_original: str = "",
    perfil: str = "padrao",
) -> dict:
    cripto = (criptografia or "").upper()
    pontuacao = 100
    alertas: list[str] = []
    recomendacoes: list[str] = []
    perfil_norm = (perfil or "padrao").lower()

    if cripto in {"OPEN", "ABERTA", "NONE"}:
        pontuacao -= 60
        alertas.append("Rede aberta sem criptografia de enlace.")
        recomendacoes.append("Ative WPA2-AES ou WPA3 e use chave forte.")
    elif cripto == "WEP":
        pontuacao -= 50
        alertas.append("Criptografia WEP obsoleta e insegura.")
        recomendacoes.append("Migre imediatamente para WPA2 ou WPA3.")
    elif cripto == "WPA":
        pontuacao -= 25
        alertas.append("Protocolo WPA legado; prefira WPA2 ou WPA3.")
        recomendacoes.append("Atualize para WPA2-PSK (AES) ou WPA3-SAE.")
    elif cripto == "WPA2":
        pontuacao -= 5
        recomendacoes.append("WPA2 e aceitavel; se o roteador suportar, ative WPA3.")
    elif cripto == "WPA3":
        recomendacoes.append("Protocolo WPA3 moderno detectado.")
    else:
        pontuacao -= 15
        alertas.append(f"Criptografia nao padronizada ou nao informada ({cripto or 'N/A'}).")

    entropia = float(analise_segredo.get("entropia_bits", 0.0))
    tamanho = int(analise_segredo.get("tamanho", len(segredo_original)))
    classes = analise_segredo.get("classes", [])

    if "pin_numerico" in classes and tamanho <= 8:
        pontuacao -= 25
        alertas.append("Segredo parece um PIN numerico curto/limitado.")
        recomendacoes.append("Evite PINs curtos; utilize frase-senha longa e variada.")

    if tamanho < 8:
        pontuacao -= 20
        alertas.append("Comprimento abaixo de 8 caracteres.")
    elif tamanho < 12:
        pontuacao -= 8
        recomendacoes.append("Considere usar 12 ou mais caracteres para maior margem de seguranca.")

    if entropia < 45:
        pontuacao -= 20
        alertas.append(f"Entropia baixa ({entropia} bits).")
    elif entropia < 65:
        pontuacao -= 8

    if perfil_norm == "rigoroso":
        if cripto not in {"WPA2", "WPA3"}:
            pontuacao -= 15
            alertas.append("Perfil rigoroso exige no minimo WPA2 ou WPA3.")
        if entropia < 70:
            pontuacao -= 10
            alertas.append("Perfil rigoroso recomenda entropia minima de 70 bits.")
    elif perfil_norm == "domestico":
        recomendacoes.append("Perfil domestico: mantenha firmware do roteador atualizado e guest network isolada.")

    pontuacao = max(0, min(100, pontuacao))

    if pontuacao >= 80:
        nivel_risco = "baixo"
    elif pontuacao >= 50:
        nivel_risco = "medio"
    else:
        nivel_risco = "alto"

    return {
        "perfil": perfil_norm,
        "pontuacao_seguranca": pontuacao,
        "nivel_risco": nivel_risco,
        "alertas": alertas,
        "recomendacoes": recomendacoes,
    }


def comparar_perfis_rede(
    criptografia: str,
    analise_segredo: dict,
    segredo_original: str = "",
) -> dict[str, dict]:
    perfis = ("padrao", "domestico", "rigoroso")
    return {
        p: avaliar_politica_rede(
            criptografia=criptografia,
            analise_segredo=analise_segredo,
            segredo_original=segredo_original,
            perfil=p,
        )
        for p in perfis
    }
