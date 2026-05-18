#!/usr/bin/env bash
set -euo pipefail

BIN="target/debug/caa-swisslock"

banner() {
  echo
  echo "======================================================"
  echo " $1"
  echo "======================================================"
}

run() {
  # Affiche la commande puis l'exécute
  echo "+ $*"
  "$@"
}

run_prog() {
  # Lance le binaire et enlève le bruit de Cargo (assume déjà compilé)
  echo "+ $BIN $*"
  "$BIN" "$@"
}

run_with_pw() {
  # Envoie le mot de passe (avec newline) sur stdin si présent
  local args=("$@")
  if [ -f test_data/.server_password ]; then
    (cat test_data/.server_password; echo) | "$BIN" "${args[@]}"
  else
    "$BIN" "${args[@]}"
  fi
}

banner "0) Build"
run cargo build -q

banner "1) Préparer des données (profondeur de dossiers)"
rm -rf test_data
mkdir -p test_data/test_depth0/test_depth1
echo "hello A" > test_data/a.txt
echo "hello B" > test_data/b.txt
head -c 1024 </dev/urandom > test_data/random.bin
echo "deep C" > test_data/test_depth0/c.txt
echo "deeper E" > test_data/test_depth0/test_depth1/e.txt
run tree test_data

banner "2) Self-test crypto (ML-KEM / ML-DSA / wrap MEK)"
echo "Objectif: prouver que PQ KEM, signatures et wrap/unwap fonctionnent."
run_prog crypto-selftest

banner "3) Initialisation serveur (génère les clés PQ)"
echo "Objectif: générer/charger les clés serveur (ML-KEM-1024 + ML-DSA-87)."
run_prog server-init
run ls -lh server_keys.json

banner "4) Chiffrement récursif"
echo "Objectif: MEK aléatoire, clé unique par fichier via HKDF(MEK, chemin), chiffrement AES-256-GCM."
rm -f test_data/.caa_state test_data/**/*.enc test_data/**/*.dec 2>/dev/null || true
run_prog encrypt --dir test_data
echo
echo "Mot de passe de démo (stocké localement): $(cat test_data/.server_password)"
run tree test_data

banner "5) Déchiffrement d'un seul fichier (sans saisie)"
echo "Objectif: montrer qu'un seul fichier peut être déverrouillé."
run_with_pw unlock-one --dir test_data --file test_depth0/test_depth1/e.txt.enc
echo "Contenu obtenu:"
run cat test_data/test_depth0/test_depth1/e.txt.dec

banner "6) Déchiffrement complet (sans saisie)"
echo "Objectif: déchiffrer tous les .enc récursivement."
run_with_pw unlock-all --dir test_data
run tree test_data

banner "7) Démonstration d'intégrité (AES-GCM)"
echo "Objectif: modifier un .enc => le tag AEAD ne matche plus => déchiffrement refusé."
printf 'X' | dd of=test_data/a.txt.enc bs=1 seek=20 count=1 conv=notrunc 2>/dev/null
set +e
run_with_pw unlock-one --dir test_data --file a.txt.enc
set -e

banner "FIN"
