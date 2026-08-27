# Day 011 — SOC338 : Lumma Stealer via ClickFix Phishing

| | |
|---|---|
| Plateforme | [LetsDefend](https://letsdefend.io/) |
| Catégorie | SOC — Alert Triage / Incident Response |
| Type | Data Leakage — Phishing |
| Sévérité | Critical |
| Difficulté | Medium |
| Date | 2026-08-27 |
| Verdict | **True Positive** |

Premier lab d'un type nouveau dans ce challenge : au lieu d'analyser un artefact figé (PCAP, dump, hash), on joue un **analyste SOC** face à une **alerte réelle**, qu'on doit trier, investiguer et clôturer via un **playbook** — le quotidien d'un Tier 1.

## Contexte

Alerte **SOC338 – Lumma Stealer - DLL Side-Loading via Click Fix Phishing**. Un email de phishing distribuant l'infostealer **Lumma** via la technique **ClickFix**. Objectif : déterminer si l'attaque a réussi et contenir l'incident.

![Alerte SOC338 prise en charge](screenshots/01-alerte-soc338-investigation.png)

## Détail de l'alerte

Le panneau de l'alerte donne déjà l'essentiel :

| Champ | Valeur |
|---|---|
| Event Time | 2025-03-13 09:44 |
| Alert Type | Data Leakage |
| SMTP Address | `132.232.40.201` |
| **Device Action** | **Allowed** (le mail a été livré) |
| E-mail Subject | *Upgrade your system to Windows 11 Pro for FREE* |
| Source Address | `update@windows-update.site` |
| Destination Address | `dylan@letsdefend.io` |
| Trigger Reason | *Redirected site contains a click fix script for Lumma Stealer distribution* |

![Détail de l'alerte - Device Action Allowed](screenshots/02-detail-alerte-device-action-allowed.png)

## La technique ClickFix

Le corps du mail imite une mise à jour Windows 11 (appât « gratuit » + compte à rebours = fausse urgence) et contient des instructions piégées :

```
Step 1: Press & hold the Windows Key + R
Step 2: In the verification window, press Ctrl + V
Step 3: Press Enter on your keyboard to finish
```

Le principe : le faux site copie discrètement une commande malveillante dans le **presse-papier** de la victime, puis lui demande d'ouvrir la boîte **Exécuter** (Win+R), de **coller** (Ctrl+V) et de **valider** (Entrée). La victime **exécute donc elle-même** le malware — aucune pièce jointe à bloquer. C'est ce qui rend ClickFix efficace contre les défenses classiques.

## Investigation (playbook)

### Étape 1 — Y a-t-il une pièce jointe ou une URL ?

Pas de pièce jointe, mais une URL (`https://www.windows-update.site/`) → **Yes**.

![Playbook - pièce jointe ou URL](screenshots/03-playbook-attachments-urls.png)

### Étape 2 — Analyse de l'URL (réputation externe)

On copie l'URL (sans jamais la visiter) et on la soumet à VirusTotal.

![Playbook - analyse URL](screenshots/04-playbook-analyse-url.png)

**12/92** moteurs classent l'URL comme **Malicious / Malware / Phishing** (Kaspersky, BitDefender, Fortinet, Sophos, SOCRadar-Phishing…). Combiné au domaine usurpant Microsoft et à la technique ClickFix → **Malicious**, sans ambiguïté.

![VirusTotal - URL malveillante 12/92](screenshots/05-virustotal-url-malicious.png)

### Étape 3 — Le mail a-t-il été livré ?

`Device Action: Allowed` → le mail est passé les défenses → **Delivered**.

![Playbook - mail livré](screenshots/06-playbook-mail-delivered.png)

### Étape 4 — Containment : supprimer le mail

On supprime le mail malveillant de la boîte de la victime pour empêcher tout (re)clic.

![Playbook - suppression de l'email](screenshots/07-playbook-delete-email.png)

### Étape 5 — Quelqu'un a-t-il ouvert l'URL malveillante ?

C'est la question décisive : recevoir ≠ être infecté. On vérifie dans **Log Management**.

![Playbook - quelqu'un a-t-il ouvert ?](screenshots/08-playbook-someone-opened.png)

Deux logs pour `windows-update.site` :

```
06:44:32  Exchange  132.232.40.201:23542 -> 172.16.20.3:25    (arrivée du mail, SMTP)
20:26:08  Proxy     172.16.17.216:27672  -> 132.232.40.201:443 (clic ! connexion sortante)
```

La ligne **Proxy** prouve qu'un poste interne (`172.16.17.216`) a **contacté le serveur malveillant** → la victime a cliqué → **Opened**.

![Log Management - connexion vers le C2](screenshots/09-logmanagement-connexion-c2.png)

### Étape 6 — Containment : isoler la machine

Type de menace = Data Leakage (exfiltration). On **isole** immédiatement le poste via l'EDR pour couper toute communication C2, sans l'éteindre (preuves préservées).

![Playbook - containment EDR](screenshots/10-playbook-containment.png)

Machine `172.16.17.216` (hostname **Dylan**) isolée avec succès. Et la liste des processus **confirme l'exécution du ClickFix** :

```
explorer.exe  ->  powershell.exe (PID 624)  ->  mshta.exe (PID 7284)
```

`explorer.exe → powershell.exe` = la signature du **Win+R** (l'utilisateur a lancé PowerShell via Exécuter). `powershell.exe → mshta.exe` = récupération du payload via un LOLBin. **L'infection est prouvée.**

![Endpoint - host isolé + chaîne ClickFix](screenshots/11-endpoint-host-contained-clickfix.png)

### Étape 7 — Documentation des IOCs

| Value | Comment | Type |
|---|---|---|
| `update@windows-update.site` | expéditeur du phishing | E-mail Sender |
| `dylan@letsdefend.io` | destinataire (victime) | E-mail |
| `windows-update.site` | domaine malveillant | URL |
| `132.232.40.201` | serveur attaquant (SMTP + C2) | IP |
| `172.16.17.216` | poste compromis (Dylan) | IP / Host |

![Playbook - documentation des artefacts](screenshots/12-playbook-add-artifacts.png)

### Étape 8 — Analyst Note

![Playbook - note d'analyse](screenshots/13-playbook-analyst-note.png)

### Étape 9 — Verdict final

Chaîne de preuves complète : mail livré → URL malveillante confirmée → connexion sortante vers le C2 → ClickFix exécuté. → **True Positive**.

![Playbook - Review & Submit True Positive](screenshots/14-playbook-review-truepositive.png)

Case clôturé, playbook 100 %.

![Case clôturé - rapport](screenshots/15-case-closed-rapport.png)

## Récapitulatif

| Élément | Valeur |
|---|---|
| Verdict | **True Positive** |
| Vecteur | Phishing ClickFix (usurpation Microsoft) |
| Malware | Lumma Stealer |
| Expéditeur | `update@windows-update.site` |
| Serveur attaquant | `132.232.40.201` (SMTP + C2) |
| Domaine malveillant | `windows-update.site` |
| Poste compromis | `172.16.17.216` (Dylan) |
| Actions | mail supprimé, host isolé (EDR), IOCs documentés |

Chaîne d'attaque :

```
phishing "Windows 11 gratuit" (livré)  ->  clic sur windows-update.site
   ->  ClickFix : Win+R / Ctrl+V / Entrée (explorer -> powershell -> mshta)
   ->  Lumma Stealer executé  ->  connexion C2 132.232.40.201:443
```

Mapping MITRE ATT&CK : T1566.002 (Spearphishing Link), T1204.001 (User Execution: Malicious Link), T1059.001 (PowerShell), T1218.005 (Mshta), T1574.002 (DLL Side-Loading), T1027 (Obfuscation), T1105 (Ingress Tool Transfer).

## Ce que je retiens

Premier lab « analyste SOC » : ici on ne cherche pas une réponse cachée, on **prend une décision** (True/False Positive) en suivant un playbook et en apportant des **preuves** à chaque étape. Le point clé que ce lab enseigne : **recevoir un mail ≠ être infecté**. La preuve de l'infection ne vient pas du mail, mais de la corrélation entre le **log réseau** (connexion sortante vers le C2) et l'**endpoint** (chaîne `explorer → powershell → mshta`). Et la logique de containment en deux temps — supprimer le mail puis isoler la machine — pour couper la menace sans détruire les preuves.

## Côté défense / recommandations

- Réinitialiser les identifiants de l'utilisateur (Lumma vole cookies et mots de passe) et réimager le poste `172.16.17.216`.
- Bloquer les IOCs sur le périmètre : `windows-update.site`, `132.232.40.201`.
- Chercher si d'autres employés ont reçu le même mail (même expéditeur/sujet) et le supprimer partout.
- Sensibiliser les utilisateurs à ClickFix : **aucune vraie mise à jour ne demande de coller une commande dans Win+R**.
- Détection : alerter sur `explorer.exe → powershell.exe` suivi de `mshta.exe`, et sur l'exécution de commandes depuis la boîte Exécuter.
