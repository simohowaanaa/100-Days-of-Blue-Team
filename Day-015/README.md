# Day 015 — Intel101 Lab (OSINT)

| | |
|---|---|
| Plateforme | [CyberDefenders](https://cyberdefenders.org/blueteam-ctf-challenges/intel101/) |
| Catégorie | Threat Intel — OSINT |
| Difficulté | Medium — Retired |
| Date | 2026-09-01 |
| Outils | Whois, Wayback Machine (archive.org), Google Lens |
| Tactique | Reconnaissance |

Lab retiré, donc les réponses sont incluses. Premier lab **OSINT** du challenge : on extrait des informations à partir de sources **publiques** (registres de domaines, archives web, images).

## Contexte

L'OSINT (Open Source Intelligence) consiste à collecter et analyser des données **publiquement accessibles** pour produire du renseignement — un travail quotidien de l'analyste threat intel. Chaque question est une mini-enquête avec un outil dédié.

## Q1 — Registrar de jameskainth.com

Un domaine est enregistré via un **registrar** (l'entreprise qui le gère). Le **Whois** est l'annuaire public qui l'indique. Sur [who.is](https://who.is/whois/jameskainth.com), le champ *Registrar* donne la réponse.

![Q1 - Whois NameCheap](screenshots/01-q1-whois-namecheap.png)

**Réponse : `NameCheap, Inc.`**

## Q2 — ID de réunion Zoom du Cabinet britannique

Référence à un incident réel : en mars 2020, Boris Johnson a tweeté une capture du premier Cabinet Meeting tenu sur **Zoom**, sur laquelle **l'ID de réunion était visible** en haut de la fenêtre. En retrouvant cette image (recherche `Boris Johnson Zoom cabinet meeting 2020`), on lit `Zoom Meeting ID: 539-544-323`.

![Q2 - capture Zoom du Cabinet](screenshots/02-q2-zoom-meeting-id.jpeg)

**Réponse : `539544323`**

> Leçon de sécurité : une capture d'écran peut exposer des données sensibles (ici un ID de réunion), permettant à des inconnus de rejoindre une réunion mal protégée.

## Q3 — Nom de poisson le plus récemment attribué (UVM 2019)

La classe **WFB 232 – Ichthyology** de l'Université du Vermont a fait nommer des poissons en 2019. La page actuelle ayant changé, on passe par la **Wayback Machine** : en explorant les URL archivées de `www.uvm.edu/rsenr/wfb232/`, on trouve le fichier **`studentfishnames2019.xls`**.

![Q3 - Wayback Machine, fichier studentfishnames2019](screenshots/03-q3-wayback-studentfishnames.png)

Le tableau associe chaque étudiant à un ordre de poissons. La **dernière ligne attribuée** (Wilkins, Dylan D.) donne :

![Q3 - tableau, dernier nom attribué](screenshots/04-q3-excel-saccopharyngiformes.png)

**Réponse : `Saccopharyngiformes`**

> La Wayback Machine ([web.archive.org](https://web.archive.org)) archive les pages web à différentes dates : indispensable pour retrouver du contenu modifié ou supprimé.

## Q4 — État d'où vient la photo

Recherche d'image inversée avec **Google Lens** : la statue de Ptéranodon de la photo est identifiée comme celle de **Dinosaur Land**, à **White Post, Virginia**.

![Q4 - Google Lens, Virginia](screenshots/05-q4-google-lens-virginia.png)

**Réponse : `Virginia`**

## Récapitulatif

| Q | Élément | Réponse | Outil |
|---|---|---|---|
| 1 | Registrar de jameskainth.com | `NameCheap, Inc.` | Whois |
| 2 | ID réunion Zoom (Cabinet UK) | `539544323` | recherche web |
| 3 | Poisson le plus récent (UVM 2019) | `Saccopharyngiformes` | Wayback Machine |
| 4 | État de la photo | `Virginia` | Google Lens |

## Ce que je retiens

Premier lab OSINT, et une leçon claire : chaque type d'information a son outil. Un domaine → **Whois**. Un événement public → recherche + lecture de l'image source (et les captures d'écran fuient des données, comme l'ID Zoom). Du contenu web disparu → **Wayback Machine** (trouver l'URL, choisir la bonne date, lire l'archive). Une photo à géolocaliser → **Google Lens** (reverse image search). L'OSINT ne « pirate » rien : tout est public, il faut juste savoir où chercher et croiser les sources. Piège que j'ai failli manquer : le « nom le plus récent » (Q3) était bien la dernière ligne du tableau archivé, pas un choix intuitif.

## Côté défense / usage blue team

- Surveiller son propre **footprint** OSINT : ce qu'un attaquant peut apprendre publiquement sur l'organisation (domaines, employés, documents indexés).
- Sensibiliser aux **captures d'écran** : masquer les IDs, chemins, tokens et données visibles à l'arrière-plan avant de partager.
- Utiliser Whois / Wayback / reverse image search pour **enquêter** sur un domaine ou une image suspecte (phishing, usurpation) lors d'un incident.
