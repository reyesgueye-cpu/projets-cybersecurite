# Projets de cybersecurite en python 

 Deux outils defensifs realises pour apprendre , testes sous kali Linux .
 Developpes avec l'aide d'une IA.

 ## 1. Verificateur d'integrite de fichiers

Detecte les fichiers ajoutes, modifies ou supprimes (SHA-256) .
La reference est signee par HMAC pour reperer sa falsification.

    python verificateur/verificateur_integrite.py init mon-dossier -i "*.log"
    python verificateur/verificateur_integrite.py check mon-dossier -i "*.log"

Limite :un attaquant qui controle la machine peux modifier le script.

## 2. Analyseur de journaux d'authentification

Detecte la force brute (rapide ou lente) et les connexions reussies
apres plusieurs echecs.Les journaux sont fictifs.

     cd analyseur
     pytrhon generer_ogs.py 
     python analyseur.py

Limite : seul le format produit par generer_logs.py est pris en charge.
