# INTELLCAP-GETEA

Projet de gestion de dépôts de fichiers pour INTELLCAP.

---

## Description du projet

Ce projet implémente un service de gestion de dépôts (repos) et de fichiers, avec un contrôle d’accès basé sur JWT.  
Il contient deux principaux services :

- **getea** : stockage des dépôts sur le système de fichiers.
- **flask** : API REST pour interagir avec les dépôts.

MongoDB est utilisé pour stocker les métadonnées des dépôts, les règles d’accès et les logs.

---

## Fichier `generate_token.py`

Permet de générer un token JWT pour accéder à l’API.

Le token contient :

- `serviceName` : nom du service appelant.
- `serviceId` : identifiant du service.
- `exp` : date d’expiration du token (ici 1 heure après sa création).

**Usage** :

```bash
python generate_token.py
