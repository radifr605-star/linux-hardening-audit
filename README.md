# linux-hardening-audit

Outil d'**audit de durcissement (hardening) Linux** en Python, sans
dépendance externe. Projet d'apprentissage réalisé dans le cadre de la
constitution d'un portfolio en cybersécurité et administration systèmes :
code simple, commenté et testé, à relire et expliquer en entretien.

## Principe

L'outil ne se connecte à aucun serveur. Il analyse des entrées texte que
l'on collecte soi-même sur la machine à auditer :

```bash
grep -Ev "^#|^$" /etc/ssh/sshd_config > sshd.txt
find /var/www -perm -0002 -type f > world-writable.txt
ss -tuln > open-ports.txt
```

## Contrôles effectués

| Domaine | Contrôles |
|---|---|
| SSH | `PermitRootLogin`, `PasswordAuthentication`, `Port`, `MaxAuthTries` |
| Droits de fichiers | fichiers *world-writable* (modifiables par tous) |
| Surface d'attaque | ports en écoute à risque (FTP, Telnet, MySQL, Redis, RDP...) |

Chaque constat est classé `OK` / `WARNING` / `CRITICAL`, accompagné d'une
recommandation de remédiation, et le rapport global est noté **/100**.

## Utilisation

```bash
# Avec les fichiers d'exemple fournis (configuration volontairement
# perfectible, données fictives)
python -m hardening_audit --sshd samples/sshd_config.sample \
    --world-writable samples/world-writable.txt \
    --open-ports samples/open-ports.txt

# Même audit en JSON, pour automatiser ou archiver
python -m hardening_audit --sshd samples/sshd_config.sample --format json
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limites assumées

- Audit hors ligne, sur fichiers fournis : il ne remplace ni un scanner
  de vulnérabilités, ni une revue complète (mises à jour, pare-feu,
  utilisateurs, sudoers, journalisation...).
- Changer le port SSH réduit le bruit des scans mais n'est pas une
  protection en soi : clés SSH, `fail2ban` et pare-feu restent la base.
- Le barème /100 est pédagogique et arbitraire ; l'important est la
  liste priorisée des remédiations.

## Licence

MIT — voir [LICENSE](LICENSE).
