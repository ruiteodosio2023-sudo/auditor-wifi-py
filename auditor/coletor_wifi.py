import json
import shutil
import subprocess


def _rodar_comando_json(comando: list[str]) -> list[dict] | dict | None:
    if not shutil.which(comando[0]):
        return None
    try:
        proc = subprocess.run(comando, capture_output=True, text=True, timeout=6, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return json.loads(proc.stdout)
    except Exception:
        return None


def obter_redes_tablet(redes_manuais: list[str] | None = None) -> dict:
    """
    Obtém informações da conexão/scan Wi-Fi via termux-api quando disponível,
    com fallback seguro para redes manuais ou conexão atual com SSID mascarado.
    """
    redes_encontradas: list[dict] = []
    fonte = "nenhuma"

    scan = _rodar_comando_json(["termux-wifi-scaninfo"])
    if isinstance(scan, list) and scan:
        fonte = "termux_wifi_scaninfo"
        for item in scan:
            ssid = (item.get("ssid") or "").strip()
            if ssid:
                redes_encontradas.append({
                    "ssid": ssid,
                    "bssid": item.get("bssid", ""),
                    "rssi": item.get("rssi"),
                    "frequencia_mhz": item.get("frequency_mhz"),
                })

    if not redes_encontradas:
        conexao = _rodar_comando_json(["termux-wifi-connectioninfo"])
        if isinstance(conexao, dict) and conexao.get("supplicant_state") == "COMPLETED":
            ssid_raw = (conexao.get("ssid") or "").strip()
            ssid_final = ssid_raw if ssid_raw and ssid_raw != "<unknown ssid>" else "Rede_Conectada_Oculta"
            fonte = "termux_wifi_connectioninfo"
            redes_encontradas.append({
                "ssid": ssid_final,
                "ssid_oculto_android": ssid_raw == "<unknown ssid>" or not ssid_raw,
                "rssi": conexao.get("rssi"),
                "frequencia_mhz": conexao.get("frequency_mhz"),
                "link_speed_mbps": conexao.get("link_speed_mbps"),
                "ip": conexao.get("ip", ""),
            })

    if not redes_encontradas and redes_manuais:
        fonte = "lista_manual_tablet"
        for nome in redes_manuais:
            limpo = (nome or "").strip()
            if limpo:
                redes_encontradas.append({"ssid": limpo})

    return {
        "fonte": fonte,
        "total_redes": len(redes_encontradas),
        "redes": redes_encontradas,
    }
