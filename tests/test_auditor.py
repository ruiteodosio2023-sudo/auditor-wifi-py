import hashlib
from pathlib import Path
from auditor.anomalias import detectar_anomalias_ambiente
from auditor.canais import analisar_canais_redes, estimar_canal_wifi
from auditor.comparador import comparar_com_historico, salvar_snapshot_scan
from auditor.criptografia import calcular_espaco_busca, simular_forca_bruta_local
from auditor.diagnostico import diagnosticar_sinal_rede
from auditor.estatisticas import calcular_estatisticas_sinal
from auditor.exportador import (
    calcular_saude_ambiente,
    exportar_csv_auditoria,
    gerar_relatorio_markdown,
    gerar_resumo_executivo,
    limpar_relatorios_antigos,
)
from auditor.inventario import consolidar_inventario_redes
from auditor.laboratorio import auditar_hash_laboratorio, gerar_candidatos_pin
from auditor.politica import avaliar_politica_rede, comparar_perfis_rede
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


def test_perfis_limpeza_e_relatorios(tmp_path):
    assert estimar_canal_wifi(2412) == 1
    assert estimar_canal_wifi(5180) == 36

    sim = simular_forca_bruta_local("Teste@2026#9")
    perfis = comparar_perfis_rede("WPA2", sim, "Teste@2026#9")
    assert set(perfis.keys()) == {"padrao", "domestico", "rigoroso"}

    for idx in range(4):
        (tmp_path / f"tablet_wifi_2026010{idx}_000000.txt").write_text("x", encoding="utf-8")
    removidos = limpar_relatorios_antigos(pasta=str(tmp_path), manter_ultimos=1)
    assert len(removidos) == 2

    redes_atuais = [
        {"ssid": "RedeA", "bssid": "aa:bb:cc:dd:ee:01", "rssi": -60, "frequencia_mhz": 5180},
    ]
    canais = analisar_canais_redes(redes_atuais)
    pol = avaliar_politica_rede("WPA2", sim, "Teste@2026#9", perfil="rigoroso")
    diag = diagnosticar_sinal_rede(redes_atuais[0])
    auditorias = [
        {"ssid": "RedeA", "criptografia": "WPA2", "analise_segredo": sim, "politica_seguranca": pol, "diagnostico_sinal": diag}
    ]
    est = calcular_estatisticas_sinal(auditorias)
    anom = detectar_anomalias_ambiente(auditorias, canais)
    assert Path(gerar_relatorio_markdown(auditorias, canais, est, anom, pasta=str(tmp_path))).exists()
    assert Path(exportar_csv_auditoria(auditorias, pasta=str(tmp_path))).exists()
    assert Path(gerar_resumo_executivo(auditorias, canais, pasta=str(tmp_path))).exists()
