from auditor.criptografia import simular_forca_bruta_local

CRIPTOGRAFIAS_SUPORTADAS = {"WEP", "WPA", "WPA2", "WPA3"}


def auditar_perfil_rede(
    ssid: str,
    criptografia: str,
    senha_ou_pin: str,
    dry_run: bool = True,
) -> dict:
    ssid_limpo = (ssid or "").strip()
    cripto_limpa = (criptografia or "").strip().upper()
    segredo_limpo = (senha_ou_pin or "").strip()

    if not ssid_limpo:
        raise ValueError("Informe o nome da rede (SSID).")
    if cripto_limpa not in CRIPTOGRAFIAS_SUPORTADAS:
        raise ValueError(f"Criptografia inválida. Use uma de: {', '.join(sorted(CRIPTOGRAFIAS_SUPORTADAS))}.")
    if not segredo_limpo:
        raise ValueError("Informe a senha ou código PIN de teste.")

    analise = simular_forca_bruta_local(segredo_limpo)
    alertas = []

    if cripto_limpa in {"WEP", "WPA"}:
        alertas.append(f"Protocolo {cripto_limpa} é obsoleto; prefira WPA2 ou WPA3.")
    if segredo_limpo.isdigit() and len(segredo_limpo) <= 8:
        alertas.append("PIN/senha puramente numérico tem espaço de busca reduzido.")
    if len(segredo_limpo) < 12:
        alertas.append("Chave com menos de 12 caracteres reduz a resistência da rede.")

    return {
        "ssid": ssid_limpo,
        "criptografia": cripto_limpa,
        "modo": "simulado_dry_run" if dry_run else "auditoria_local",
        "dry_run": dry_run,
        "analise_segredo": analise,
        "alertas": alertas,
    }
