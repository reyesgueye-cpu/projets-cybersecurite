import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

SEUIL = 5
FENETRE = timedelta(seconds=60)
motif = re.compile(r"Failed password for (\S+) from (\S+)")
motif_ok = re.compile(r"Accepted password for (\S+) from (\S+)")

echecs = Counter()
cibles = defaultdict(set)
heures = defaultdict(list)

with open("auth.log") as f:
    for ligne in f:
        resultat = motif.search(ligne)
        if resultat:
            user, ip = resultat.groups()
            echecs[ip] += 1
            cibles[ip].add(user)
            heures[ip].append(datetime.fromisoformat(ligne.split()[0]))

        succes = motif_ok.search(ligne)
        if succes:
            user, ip = succes.groups()
            if echecs[ip] >= SEUIL:
                print(f"[CRITIQUE] {ip} : connexion réussie sur {user} après {echecs[ip]} échecs")

for ip, nombre in echecs.most_common():
    if nombre >= SEUIL:
        t = sorted(heures[ip])
        rapide = any(t[i + SEUIL - 1] - t[i] <= FENETRE for i in range(len(t) - SEUIL + 1))
        type_attaque = "RAPIDE" if rapide else "LENTE"
        print(f"[ALERTE {type_attaque}] {ip} : {nombre} échecs, comptes : {', '.join(cibles[ip])}")
