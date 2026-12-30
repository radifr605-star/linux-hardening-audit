"""Audit de durcissement (hardening) d'un serveur Linux.

L'outil ne se connecte à aucun serveur : il analyse des *entrées texte*
que l'on peut collecter soi-même, par exemple :

    grep -E "^(PermitRootLogin|PasswordAuthentication|Port)" /etc/ssh/sshd_config
    find /var/www -perm -0002 -type f          # fichiers world-writable
    ss -tuln                                    # ports en écoute

Chaque contrôle produit un constat (OK / WARNING / CRITICAL), une
recommandation de remédiation et une déduction sur un score /100.
Le rapport sort en Markdown (lisible) ou en JSON (automatisable).
"""
import argparse
import json
import re
import sys

# Ports dont l'exposition mérite une alerte (service, raison)
RISKY_PORTS = {
    21: ("FTP", "Protocole en clair : préférer SFTP/FTPS."),
    23: ("Telnet", "Protocole en clair : remplacer par SSH."),
    3306: ("MySQL", "Base de données : ne pas exposer sur Internet."),
    5432: ("PostgreSQL", "Base de données : ne pas exposer sur Internet."),
    6379: ("Redis", "Souvent sans authentification : restreindre l'accès."),
    27017: ("MongoDB", "Base de données : ne pas exposer sur Internet."),
    3389: ("RDP", "Bureau à distance : restreindre par pare-feu/VPN."),
}


def parse_sshd_config(text: str) -> dict:
    """Lit une configuration sshd : première occurrence active de chaque clé.

    Les lignes commentées (#) sont ignorées, comme le fait sshd.
    """
    config = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        if len(parts) == 2:
            key, value = parts[0].lower(), parts[1].strip()
            config.setdefault(key, value)  # sshd garde la première valeur
    return config


def _finding(check, status, detail, remediation, penalty):
    return {"check": check, "status": status, "detail": detail,
            "remediation": remediation, "penalty": penalty}


def audit_sshd(config: dict) -> list:
    findings = []
    root_login = config.get("permitrootlogin", "prohibit-password").lower()
    if root_login == "yes":
        findings.append(_finding(
            "SSH PermitRootLogin", "CRITICAL",
            "Connexion directe en root autorisée.",
            "Mettre `PermitRootLogin no` et utiliser un compte nominatif + sudo.", 25))
    else:
        findings.append(_finding(
            "SSH PermitRootLogin", "OK",
            f"PermitRootLogin = {root_login}.", "Aucune action.", 0))

    password_auth = config.get("passwordauthentication", "yes").lower()
    if password_auth == "yes":
        findings.append(_finding(
            "SSH PasswordAuthentication", "WARNING",
            "Authentification par mot de passe activée (surface de force brute).",
            "Passer aux clés SSH puis `PasswordAuthentication no`.", 15))
    else:
        findings.append(_finding(
            "SSH PasswordAuthentication", "OK",
            "Authentification par mot de passe désactivée.", "Aucune action.", 0))

    port = config.get("port", "22")
    if port == "22":
        findings.append(_finding(
            "SSH Port", "WARNING",
            "Port SSH par défaut (22), cible des scans automatisés.",
            "Optionnel : changer de port réduit le bruit, sans remplacer "
            "les clés SSH ni fail2ban.", 5))
    else:
        findings.append(_finding(
            "SSH Port", "OK", f"Port SSH personnalisé ({port}).",
            "Aucune action.", 0))

    max_auth = config.get("maxauthtries")
    if max_auth is None or int(max_auth) > 4:
        findings.append(_finding(
            "SSH MaxAuthTries", "WARNING",
            f"MaxAuthTries = {max_auth or 'non défini (défaut 6)'}.",
            "Limiter à 3 ou 4 tentatives : `MaxAuthTries 3`.", 5))
    else:
        findings.append(_finding(
            "SSH MaxAuthTries", "OK", f"MaxAuthTries = {max_auth}.",
            "Aucune action.", 0))
    return findings


def audit_world_writable(paths) -> list:
    """paths : liste de chemins world-writable (sortie de `find -perm -0002`)."""
    paths = [p.strip() for p in paths if p.strip() and not p.strip().startswith("#")]
    if not paths:
        return [_finding("Fichiers world-writable", "OK",
                         "Aucun fichier modifiable par tous signalé.",
                         "Aucune action.", 0)]
    return [_finding(
        "Fichiers world-writable", "CRITICAL",
        f"{len(paths)} fichier(s) modifiable(s) par tous : " + ", ".join(paths[:5])
        + ("..." if len(paths) > 5 else ""),
        "Retirer le droit d'écriture pour 'others' : `chmod o-w <fichier>`, "
        "puis vérifier le propriétaire et les droits nécessaires.", 20)]


def parse_open_ports(lines) -> list:
    """Extrait les ports d'une sortie type `ss -tuln` ou d'une liste simple.

    Accepte des lignes comme "tcp LISTEN 0 128 0.0.0.0:22" ou "22/tcp ssh".
    """
    ports = []
    for line in lines:
        for match in re.finditer(r"(?::|\b)(\d{1,5})/(?:tcp|udp)\b|:(\d{1,5})\b", line):
            port = int(match.group(1) or match.group(2))
            if 0 < port <= 65535 and port not in ports:
                ports.append(port)
    return sorted(ports)


def audit_open_ports(ports) -> list:
    findings = []
    risky = [p for p in ports if p in RISKY_PORTS]
    for port in risky:
        service, advice = RISKY_PORTS[port]
        findings.append(_finding(
            f"Port {port} ({service})", "WARNING",
            f"Le port {port}/{service} est en écoute.",
            advice + " Vérifier le pare-feu (ufw/iptables).", 10))
    if not risky:
        findings.append(_finding(
            "Ports ouverts", "OK",
            f"Aucun port à risque connu parmi : {ports or 'aucun'}.",
            "Continuer à n'exposer que les services nécessaires.", 0))
    return findings


def run_audit(sshd_text: str = "", world_writable=(), open_ports_lines=()) -> dict:
    findings = []
    if sshd_text:
        findings += audit_sshd(parse_sshd_config(sshd_text))
    findings += audit_world_writable(world_writable)
    findings += audit_open_ports(parse_open_ports(open_ports_lines))
    score = max(0, 100 - sum(f["penalty"] for f in findings))
    return {"score": score, "findings": findings}


def to_markdown(report: dict) -> str:
    lines = [f"# Rapport d'audit de durcissement Linux",
             "", f"**Score : {report['score']}/100**", "",
             "| Contrôle | Statut | Détail | Remédiation |",
             "|---|---|---|---|"]
    for f in report["findings"]:
        lines.append(f"| {f['check']} | {f['status']} | {f['detail']} "
                     f"| {f['remediation']} |")
    return "\n".join(lines) + "\n"


def _read_lines(path):
    if not path:
        return []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return fh.read().splitlines()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="linux-hardening-audit",
        description="Audit de durcissement Linux (SSH, droits, ports) avec score.")
    parser.add_argument("--sshd", help="Fichier de configuration sshd à analyser")
    parser.add_argument("--world-writable",
                        help="Fichier listant les chemins world-writable (un par ligne)")
    parser.add_argument("--open-ports",
                        help="Fichier de ports ouverts (sortie `ss -tuln` ou liste)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    args = parser.parse_args(argv)
    try:
        sshd_text = ""
        if args.sshd:
            with open(args.sshd, encoding="utf-8", errors="ignore") as fh:
                sshd_text = fh.read()
        report = run_audit(sshd_text,
                           _read_lines(args.world_writable),
                           _read_lines(args.open_ports))
    except OSError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(to_markdown(report))
    return 0
