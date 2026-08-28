# Day 013 — AWSRaid Lab (Cloud Forensics)

| | |
|---|---|
| Plateforme | [CyberDefenders](https://cyberdefenders.org/blueteam-ctf-challenges/awsraid/) |
| Catégorie | Cloud Forensics |
| Difficulté | Easy — Retired |
| Date | 2026-08-28 |
| Outils | Splunk (SPL), AWS CloudTrail |
| Tactiques | Credential Access, Persistence, Privilege Escalation |

Lab retiré, donc les réponses sont incluses. Premier lab **Cloud Forensics** du challenge : on analyse des logs **AWS CloudTrail** dans **Splunk** pour retracer une intrusion cloud.

## Contexte

L'organisation héberge des données critiques sur AWS. Un incident : accès non autorisé et exfiltration potentielle. Il faut analyser les journaux **CloudTrail** (le journal d'audit qui enregistre chaque appel d'API AWS) via **Splunk** pour déterminer l'ampleur de l'attaque.

Rappels de vocabulaire :
- **CloudTrail** = logs d'audit AWS (qui a fait quoi, quand, depuis quelle IP). Chaque action = un `eventName` (`GetObject`, `CreateUser`…).
- **S3** = stockage de fichiers, organisé en **buckets**.
- **IAM** = gestion des utilisateurs, groupes et permissions.
- **Splunk / SPL** = le SIEM et son langage de recherche.

![Interface de recherche Splunk](screenshots/01-splunk-accueil.webp)

## Méthode

Toutes les recherches partent de `index=* sourcetype=aws:cloudtrail` (temps sur **All time**). Réflexes clés appris ici :
- `stats count by X, Y` pour agréger, `dc()` pour compter des valeurs distinctes, `sort eventTime` pour l'ordre chronologique ;
- distinguer **`Get` (lecture / reconnaissance)** de **`Put`/`Create` (modification / action)** — confirmé par le champ **`readOnly`**.

## Q1 — Compte compromis

```
index=* sourcetype=aws:cloudtrail | stats count by userIdentity.userName, sourceIPAddress
```

En triant par `count`, un utilisateur détonne : **`helpdesk.luke`** avec **273 événements** depuis **une seule IP externe** `185.192.70.78`.

![Q1 - compte compromis](screenshots/02-q1-compte-compromis-helpdesk.webp)

Le raisonnement : la plage `173.239.214.x` est partagée par plusieurs utilisateurs (VPN d'entreprise légitime, faux signal). En revanche, `helpdesk.luke` seul, avec le **plus gros volume** depuis une **IP externe isolée**, et un comportement hors de son rôle (un compte helpdesk ne fait pas 273 appels d'API) = signature de compromission.

On confirme en listant ce que cette IP a fait — toute la chaîne d'attaque y est (CreateUser, AddUserToGroup, énumération S3, vol de clés) :

```
index=* sourcetype=aws:cloudtrail sourceIPAddress=185.192.70.78 | stats count by eventName
```

![Actions de l'attaquant depuis 185.192.70.78](screenshots/03-actions-attaquant-185.webp)

**Réponse : `helpdesk.luke`** — ATT&CK T1078 (Valid Accounts).

> Note d'enquête : l'IP `105.32.10.176` (compte `cloudops.ryan`, 192 événements) a aussi été inspectée, mais c'est `185.192.70.78` qui porte les actions malveillantes de bout en bout.

![Exploration de l'IP 105.32.10.176](screenshots/04-exploration-ip-105.webp)

## Q2 — Premier accès à un objet S3

```
index=* sourcetype=aws:cloudtrail sourceIPAddress=185.192.70.78 eventName=GetBucketAcl | sort eventTime
```

En triant par temps croissant, le premier accès S3 de l'attaquant est un `GetBucketAcl` à `2023-11-02T09:55:14Z`.

![Q2 - premier accès S3](screenshots/05-q2-premier-acces-s3.webp)

**Réponse : `2023-11-02 09:55`**

> Méthode réutilisable : filtrer la catégorie (ici les événements S3) → `sort eventTime` → prendre la première ligne. Le type exact d'événement importe moins que le fait d'avoir touché S3 en premier.

## Q3 — Bucket contenant un fichier DWG

Un `.dwg` est un plan AutoCAD. On cherche tout événement mentionnant ce type de fichier :

```
index=* sourcetype=aws:cloudtrail *.dwg | stats count by "requestParameters.bucketName"
```

Un seul bucket ressort (7 événements) : `product-designs-repository31183937` — le dépôt des designs produit (propriété intellectuelle).

![Q3 - bucket DWG](screenshots/06-q3-bucket-dwg.webp)

**Réponse : `product-designs-repository31183937`**

## Q4 — Bucket rendu public

On cherche une **modification** (`Put`) de l'accès public d'un **bucket** :

```
index=* sourcetype=aws:cloudtrail sourceIPAddress=185.192.70.78 eventName=PutBucketPublicAccessBlock
```

L'attaquant a désactivé le blocage d'accès public sur `backup-and-restore98825501`. Le champ **`readOnly: false`** confirme qu'il s'agit bien d'une modification (et non d'une lecture).

![Q4 - bucket rendu public](screenshots/07-q4-bucket-public.webp)

**Réponse : `backup-and-restore98825501`** — ATT&CK T1580 (Cloud Infrastructure Discovery) / exposition de données.

> Distinction clé : `GetBucketPublicAccessBlock` (lecture, `readOnly: true`) ≠ `PutBucketPublicAccessBlock` (modification, `readOnly: false`). Quand une question parle de « changement / création », on cherche un verbe d'action (`Put`/`Create`/`Delete`), jamais un `Get`.

## Q5 — Compte créé par l'attaquant

```
index=* sourcetype=aws:cloudtrail sourceIPAddress=185.192.70.78 eventName=CreateUser
```

Le champ `requestParameters.userName` révèle le compte créé : **`marketing.mark`** (à `09:59:33`). Nom volontairement banal (`prénom.nom`) pour se fondre parmi les vrais employés — persistance furtive.

![Q5 - CreateUser](screenshots/08-q5-createuser-marketing.webp)

**Réponse : `marketing.mark`** — ATT&CK T1136.003 (Create Account: Cloud Account).

## Q6 — Groupe d'ajout du compte

```
index=* sourcetype=aws:cloudtrail sourceIPAddress=185.192.70.78 eventName=AddUserToGroup
```

Le champ `requestParameters.groupName` donne **`Admins`**, et `userName` = `marketing.mark`. L'ajout a lieu à `09:59:38` — **5 secondes** après la création du compte (automatisé).

![Q6 - AddUserToGroup](screenshots/09-q6-addusertogroup-admins.webp)

**Réponse : `Admins`** — ATT&CK T1098 (Account Manipulation) / élévation de privilèges.

## Récapitulatif

| Q | Élément | Réponse |
|---|---|---|
| 1 | Compte compromis | `helpdesk.luke` |
| 2 | 1er accès S3 (UTC) | `2023-11-02 09:55` |
| 3 | Bucket avec DWG | `product-designs-repository31183937` |
| 4 | Bucket rendu public | `backup-and-restore98825501` |
| 5 | Compte créé | `marketing.mark` |
| 6 | Groupe | `Admins` |

Chaîne d'attaque (le 2 novembre 2023) :

```
09:55  helpdesk.luke compromis (IP attaquant 185.192.70.78)
09:55  reconnaissance S3 -> accès à product-designs-repository31183937 (.dwg volés)
09:58  bucket backup-and-restore98825501 rendu PUBLIC (PutBucketPublicAccessBlock)
09:59:33  création du compte backdoor marketing.mark (CreateUser)
09:59:38  marketing.mark ajouté au groupe Admins (AddUserToGroup) -> admin complet
```

Mapping MITRE ATT&CK : T1078 (Valid Accounts), T1530 (Data from Cloud Storage), T1580 (Cloud Infrastructure Discovery), T1136.003 (Create Cloud Account), T1098 (Account Manipulation).

## Ce que je retiens

Premier lab cloud, et la logique diffère du forensic classique : tout se lit dans **CloudTrail** via des recherches **SPL**. Deux réflexes essentiels appris ici. D'abord, repérer un compte compromis non pas par une IP isolée quelconque, mais par la combinaison **volume anormal + IP externe non partagée + comportement hors du rôle** — une IP partagée par plusieurs comptes est un VPN légitime, pas un attaquant (piège dans lequel je suis tombé au début avec `admin.john`). Ensuite, la distinction **`Get` vs `Put`/`Create`** et le champ **`readOnly`** : les questions sur un « changement » ou une « création » se résolvent en cherchant un verbe d'action, jamais une lecture. La chaîne complète — compromission → accès données → exposition publique → compte backdoor → ajout aux Admins — est un scénario d'intrusion cloud très réaliste.

## Côté défense

- Alerter sur un compte IAM utilisé depuis une IP externe inhabituelle avec un volume d'appels anormal (impossible travel / credential compromise).
- Surveiller les événements sensibles : `PutBucketPublicAccessBlock`, `PutBucketAcl`, `PutBucketPolicy` (exposition publique), `CreateUser`, `AddUserToGroup`, `AttachUserPolicy` (persistance / élévation).
- Activer S3 Block Public Access au niveau du compte pour empêcher toute mise en public d'un bucket.
- Appliquer le moindre privilège : un compte helpdesk ne devrait pas pouvoir créer d'utilisateurs ni modifier des buckets.
- Alerter sur tout ajout au groupe `Admins`.
