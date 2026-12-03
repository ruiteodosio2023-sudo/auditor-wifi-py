def avaliar_politica_rede(criptografia: str, analise_segredo: dict, segredo_original: str = "") -> dict:
    cripto = (criptografia or "").strip().upper()
    entropia = float(analise_segredo.get("entropia_bits", 0.0))
    tamanho = int(analise_segredo.get("tamanho", 0))
    classes = analise_segredo.get("classes", [])

    pontuacao = 100
    recomendacoes: list[str] = []

    if cripto == "WEP":
        pontuacao -= 50
        recomendacoes.append("WEP e obsoleto e vulneravel; migrar imediatamente para WPA2 ou WPA3.")
    elif cripto == "WPA":
        pontuacao -= 30
        recomendacoes.append("WPA (TKIP) e antigo; atualizar para WPA2-AES ou WPA3.")
    elif cripto == "WPA2":
        pontuacao -= 5
        recomendacoes.append("WPA2 e aceitavel; se o roteador suportar, ativar WPA3.")

    if "pin_numerico" in classes:
        pontuacao -= 25
        recomendacoes.append("Evitar PIN ou senha apenas numerica; usar frase-passe longa e variada.")

    if tamanho < 12:
        pontuacao -= 20
        recomendacoes.append("Aumentar o comprimento da chave para pelo menos 12 a 16 caracteres.")

    if entropia < 40:
        pontuacao -= 20
        recomendacoes.append("Entropia baixa (< 40 bits); combinar letras, numeros e simbolos.")
    elif entropia < 60:
        pontuacao -= 10
        recomendacoes.append("Entropia moderada; reforcar com maior comprimento ou simbolos.")

    if not recomendacoes and segredo_original:
        recomendacoes.append("Configuracao alinhada com boas praticas de seguranca.")

    pontuacao = max(0, min(100, pontuacao))

    if pontuacao >= 80:
        risco = "baixo"
    elif pontuacao >= 50:
        risco = "medio"
    else:
        risco = "alto"

    return {
        "pontuacao_seguranca": pontuacao,
        "nivel_risco": risco,
        "recomendacoes": recomendacoes,
    }
