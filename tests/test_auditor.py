import hashlib
from pathlib import Path
from auditor.comparador import comparar_com_historico, salvar_snapshot_scan
from auditor.criptografia import calcular_espaco_busca, simular_forca_bruta_local
from auditor.diagnostico import diagnosticar_sinal_rede
from auditor.inventario import consolidar_inventario_redes
from auditor.laboratorio import auditar_hash_laboratorio, gerar_candidatos_pin
from auditor.politica import avaliar_politica_rede
from auditor.rede import auditar_perfil_rede
from auditor.relatorio import atualizar_consolidado, salvar_relatorio


def test_pin_numerico_calcula_espaco():
    info = calcular_espaco_busca("12345678")
    assert info["combinacoes_possiveis"] == 10**8
    assert "pin_numerico" in info["classes"]


def test_auditoria_rede_wpa2():
    res = auditar_perfil_rede("RedeLab_Casa", "WPA2", "Teste@2026#9", dry_run=False)
    assert res["criptografia"] == "WPA2"
    assert res["analise_segredo"]["classificacao"] in {"moderada", "forte"}


def test_lab_hash_encontra_pin():
    alvo = hashlib.sha256(b"0042").hexdigest()
    cands = gerar_candidatos_pin(digitos=4, limite=100)
    res = auditar_hash_laboratorio(alvo, cands)
    assert res["correspondencia_encontrada"] is True
    assert res["segredo_encontrado"] == "0042"


def test_inventario_comparador_e_consolidado(tmp_path):
    snap = tmp_path / "ultimo_scan.json"
    salvar_snapshot_scan(
        [{"ssid": "RedeA", "rssi": -70}, {"ssid": "RedeAntiga", "rssi": -80}],
        arquivo_historico=str(snap),
    )

    redes_atuais = [
        {"ssid": "RedeA", "bssid": "aa:bb:cc:dd:ee:01", "rssi": -60, "frequencia_mhz": 5180},
        {"ssid": "RedeA", "bssid": "aa:bb:cc:dd:ee:01", "rssi": -65, "frequencia_mhz": 5180},
        {"ssid": "RedeB", "bssid": "aa:bb:cc:dd:ee:02", "rssi": -55, "frequencia_mhz": 2412},
    ]

    inv = consolidar_inventario_redes(redes_atuais)
    assert inv["total_leituras_brutas"] == 3
    assert inv["total_redes_unicas"] == 2

    comp = comparar_com_historico(redes_atuais, arquivo_historico=str(snap))
    assert comp["historico_encontrado"] is True
    assert "RedeB" in comp["redes_novas"]
    assert "RedeAntiga" in comp["redes_ausentes"]
    assert "RedeA" not in comp["redes_ausentes"]
    assert comp["variacoes_sinal"][0]["ssid"] == "RedeA"
    assert comp["variacoes_sinal"][0]["delta_dbm"] == 10.0

    sim = simular_forca_bruta_local("Teste@2026#9")
    pol = avaliar_politica_rede("WPA2", sim, "Teste@2026#9")
    diag = diagnosticar_sinal_rede(redes_atuais[0])

    out_rel = salvar_relatorio({"ok": True}, pasta=str(tmp_path), prefixo="teste")
    assert Path(out_rel["arquivo_json"]).exists()

    out_cons = atualizar_consolidado(
        [{"ssid": "RedeA", "criptografia": "WPA2", "analise_segredo": sim, "politica_seguranca": pol, "diagnostico_sinal": diag}],
        pasta=str(tmp_path),
        inventario=inv,
        comparativo=comp,
    )
    assert Path(out_cons["consolidado_json"]).exists()
    assert Path(out_cons["consolidado_txt"]).exists()
