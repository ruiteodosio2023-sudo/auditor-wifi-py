def diagnosticar_sinal_rede(rede: dict) -> dict:
    rssi = rede.get("rssi")
    freq = rede.get("frequencia_mhz")
    velocidade = rede.get("link_speed_mbps")

    if isinstance(rssi, (int, float)):
        if rssi >= -55:
            qualidade = "excelente"
        elif rssi >= -67:
            qualidade = "boa"
        elif rssi >= -75:
            qualidade = "razoavel"
        else:
            qualidade = "fraca"
    else:
        qualidade = "indisponivel"

    if isinstance(freq, (int, float)):
        if freq >= 5925:
            banda = "6 GHz"
        elif freq >= 5000:
            banda = "5 GHz"
        elif freq >= 2400:
            banda = "2.4 GHz"
        else:
            banda = "desconhecida"
    else:
        banda = "indisponivel"

    observacoes: list[str] = []
    if qualidade in {"razoavel", "fraca"}:
        observacoes.append("Sinal fraco ou distante pode causar quedas e reduzir a taxa real de transferencia.")
    if banda == "2.4 GHz":
        observacoes.append("Banda 2.4 GHz tem maior alcance, mas sofre mais interferencia de redes vizinhas e Bluetooth.")
    elif banda == "5 GHz":
        observacoes.append("Banda 5 GHz oferece menor interferencia e maior largura de banda, com menor alcance por paredes.")
    if isinstance(velocidade, (int, float)) and velocidade < 50:
        observacoes.append("Velocidade de enlace baixa; verificar distancia do roteador ou congestionamento do canal.")
    if not observacoes:
        observacoes.append("Sem anomalias de sinal ou enlace detetadas nos dados coletados.")

    return {
        "qualidade_sinal": qualidade,
        "banda": banda,
        "rssi_dbm": rssi,
        "frequencia_mhz": freq,
        "velocidade_mbps": velocidade,
        "observacoes": observacoes,
    }
