#import "@local/heig-vd:1.0.0": project

#set text(font: "carlito")

#show: project.with(
  title: "Miniprojet",
  subtitle: "CAA",
  authors: (
    "Nicolet Victor",
  ),
  assistants: (
    "Guyot Grégoire",
    "Saez Pablot",
  ),
  professors: (
    "Duc Alexandre",
  ),
  department: "Département des Technologie de l'information et de la communication (TIC)",
  sector: "Informatique et systèmes de communication",
  orientation: "Sécurité informatique",
  branch: "Cryptographie avancée appliquée",
  academic-year: "2025-2026",
  chapter-pagebreak: false,
)

#set par(justify: true)
#show link: set text(fill: blue)
#show link: underline

#show raw.where(block: true): block.with(
  fill: luma(246),
  inset: 8pt,
  radius: 4pt,
  width: 100%,
  stroke: 0.5pt + luma(220)
)

= Introduction

Le chiffrement des données locales est un enjeu majeur de sécurité, notamment face à
des attaques physiques, logicielles ou futures menaces liées à l’informatique quantique.
Les algorithmes cryptographiques classiques basés sur RSA ou les courbes elliptiques
sont vulnérables à des attaques quantiques théoriques, ce qui motive l’étude de solutions
post-quantiques.

Ce projet consiste à concevoir et implémenter un swisslock post-quantique en utilisant des méthodes cryptographiques résistantes aux attaques quantiques. L’objectif est de comprendre les défis techniques et les implications de la sécurité dans un contexte post-quantique.

#pagebreak()

= Architecture

Comme il a été demandé dans la consigne, aucune partie de cette architecture n'a été réalisé avec l'aide d'une IA. Cependant, les discussion avec mes camarades de classe m'ont beaucoup aidé à trouver cette architecture. Notamment M. Mathieu Emery avec qui j'ai collaboré et qui m'a beaucoup aidé.

Voilà à quoi ressemble l'architecture final de mon swisslock post-quantique :

#figure(image("images/miniprojet-schema.png", width: 100%), caption:"Schéma de l'architecture du swisslock post-quantique")

L’architecture repose sur une séparation claire entre plusieurs composants cryptographiques, chacun ayant un rôle bien défini. Le cœur du système est constitué d’une clé maîtresse appelée *Master Encryption Key* (MEK), à partir de laquelle sont dérivées toutes les clés de chiffrement utilisées pour les fichiers.

La MEK est générée de manière aléatoire et n’est jamais stockée en clair sur le disque.Elle constitue l’unique secret de haut niveau du système. Afin d’éviter le stockage d’uneclé par fichier, les clés de chiffrement individuelles sont dérivées dynamiquement à lavolée à partir de la MEK et du chemin relatif du fichier concerné. Cette dérivation estréalisée à l’aide d’une fonction de dérivation de clés (HKDF), garantissant une séparation cryptographique forte entre les fichiers.


= Choix cryptographiques
Cette section décrit les algorithmes cryptographiques sélectionnés pour le projet, ainsi que les motivations ayant conduit à ces choix. L’objectif principal était de concevoir un système sécurisé, moderne et résistant aux attaques quantiques, tout en restant compatible avec une implémentation réaliste en Rust.

== Algorithme de chiffrement
Le chiffrement des données repose sur l’algorithme AES (Advanced Encryption Standard) utilisé en mode Galois/Counter Mode (GCM) avec une clé de 256 bits. AES-256-GCM est un algorithme de chiffrement authentifié (AEAD), assurant à la fois la confidentialité et l’intégrité des données chiffrées.

Ce choix présente plusieurs avantages :
- AES est largement standardisé et éprouvé
- Le mode GCM permet de détecter toute modification des données chiffrées
- Une clé de 256 bits offre une sécurité suffisante face aux attaques quantiques connues, notamment face à l’algorithme de Grover

AES-256-GCM est utilisé aussi bien pour le chiffrement des fichiers que pour laprotection de la clé maîtresse (MEK).

== Algorithme de hashing
Dans le cadre de ce projet, Argon2id est utilisé pour transformer un mot de passe en une clé cryptographique intermédiaire, appelée Key Encryption Key (KEK). Cette clé est ensuite employée pour protéger la clé maîtresse (MEK). Les paramètres d’Argon2id (mémoire, nombre d’itérations, parallélisme) sont stockés dans l’état persistant afin de permettre la reproduction exacte du calcul lors du déchiffrement.

Bien que les fonctions de hachage classiques soient théoriquement affaiblies par l’algorithme de Grover dans un contexte quantique, Argon2id conserve un niveau de sécurité élevé grâce à son caractère mémoire-difficile, qui limite fortement les gains apportés par une accélération quantique.

== Algorithme de dérivation de clé
La dérivation des clés de chiffrement par fichier repose sur HKDF (HMAC-based Key Derivation Function), utilisant SHA-256 comme fonction de hachage sous-jacente.

HKDF est utilisée pour dériver une clé de chiffrement unique pour chaque fichier à partir de la clé maîtresse MEK et du chemin relatif du fichier :

```rs
FileKey = HKDF(MEK, chemin_fichier)
```

Cette approche permet d’éviter le stockage persistant de clés par fichier, tout en garantissant une séparation cryptographique forte entre les données chiffrées. Toute modification du chemin ou du contenu de la MEK entraîne une clé totalement différente.

== Algorithme de signature
L’authenticité et l’intégrité des métadonnées critiques du système sont assurées à l’aide de l’algorithme ML-DSA-87 (anciennement Dilithium). ML-DSA est un schéma de signature numérique post-quantique, également standardisé par le NIST.

Les signatures ML-DSA-87 sont utilisées pour signer l’état persistant du système, afin de détecter toute modification non autorisée des informations liées à la gestion des clés. Ce mécanisme permet de garantir que les paramètres cryptographiques n’ont pas été altérés entre deux exécutions du programme.

= Implémentation

Le projet a été implémenté en Rust, un langage offrant de fortes garanties de sécurité mémoire et bien adapté au développement de logiciels cryptographiques.

Les primitives cryptographiques ont été choisies conformément aux recommandations du NIST, en particulier dans le cadre de la standardisation de la cryptographie post-quantique.

Le chiffrement symétrique des données repose sur AES-256-GCM, fourni par la crate *aes-gcm* (#link("https://docs.rs/aes-gcm")). Le choix d’une clé de 256 bits est conforme aux recommandations du NIST pour assurer un niveau de sécurité de 128 bits face à des attaques quantiques, notamment l’algorithme de Grover.

La dérivation des clés par fichier utilise HKDF basé sur SHA-256, via les crates *hkdf* (#link("https://docs.rs/hkdf")) et *sha2* (#link("https://docs.rs/sha2")). SHA-256 reste considéré comme sûr dans un contexte post-quantique avec une sécurité effective d’environ 128 bits.

La dérivation de clés à partir de mots de passe repose sur Argon2id, implémenté par la crate *argon2* (#link("https://docs.rs/argon2")). Argon2id est le vainqueur du Password Hashing Competition et est recommandé pour la protection de secrets dérivés de mots de passe. Son caractère mémoire-difficile limite les gains liés aux attaques quantiques.

Les mécanismes asymétriques utilisent exclusivement des algorithmes post-quantiques standardisés par le NIST. L’algorithme ML-KEM-1024 est utilisé pour l’encapsulation de clé et offre un niveau de sécurité équivalent au niveau 5 du NIST. Les signatures numériques reposent sur ML-DSA-87, également classé au niveau de sécurité le plus élevé par le NIST. Ces primitives sont fournies par la bibliothèque *pqcrypto* (#link("https://docs.rs/pqcrypto-mlkem"), #link("https://docs.rs/pqcrypto-mldsa")).

La génération de nombres aléatoires repose sur le générateur sécurisé du système d’exploitation via *OsRng*, exposé par la crate *rand_core* (#link("https://docs.rs/rand_core")).

Les secrets sensibles sont explicitement effacés de la mémoire à l’aide de la crate *zeroize* (#link("https://docs.rs/zeroize")), réduisant l’impact potentiel d’une fuite de mémoire.

Enfin, les structures persistantes sont sérialisées avec *serde* et *serde_json* (#link("https://docs.rs/serde"), #link("https://docs.rs/serde_json")), et les données binaires sont encodées en Base64 via la crate *base64* (#link("https://docs.rs/base64")).
== Limites d’utilisation d’AES-GCM

Le mode AES-GCM impose l’utilisation de nonces uniques de 96 bits pour une clé donnée. Une réutilisation de nonce avec la même clé compromet totalement la sécurité du schéma. Avec des nonces aléatoires de 96 bits, la probabilité de collision devient non négligeable au-delà d’environ 2^32 chiffrement par clé.

De plus, selon le NIST (SP 800-38D), le volume total de données chiffrées avec une même clé AES-GCM doit rester inférieur à environ 2^39 bits (≈ 64 Go) afin de préserver les garanties d’intégrité et de confidentialité.

Dans ce projet, ces limites sont respectées grâce à la dérivation d’une clé distincte par fichier, ce qui borne naturellement le nombre de chiffrement et la taille maximale des données traitées par clé.


= Analyse de sécurité

Le modèle de sécurité du système repose sur l’hypothèse d’un attaquant disposant d’un accès complet au système de fichiers local. L’attaquant peut lire, copier ou modifier les fichiers chiffrés ainsi que les métadonnées associées, y compris l’état persistant du système.

En revanche, l’attaquant ne possède pas les clés privées du serveur logique et ne peut pas casser les primitives cryptographiques utilisées.

Grâce à l’utilisation d’un chiffrement authentifié (AES-256-GCM), toute modification des fichiers chiffrés est détectée lors du déchiffrement. La dérivation des clés par fichier garantit qu’une compromission d’un fichier ne permet pas de déchiffrer les autres.

La clé maîtresse (MEK) n’est jamais stockée en clair sur disque. Sa protection repose soit sur un mécanisme de dérivation basé sur Argon2id, soit sur des primitives post-quantiques standardisées par le NIST, offrant une résistance face aux attaques classiques et quantiques.

Enfin, la séparation logique entre le client et le serveur permet de modéliser un scénario d’escrow ou de récupération de clé, sans exposer directement les secrets cryptographiques au système local compromis.

= Paramètres cryptographiques et tailles de clés

Cette section récapitule l’ensemble des tailles de clés et des paramètres cryptographiques utilisés dans le projet, ainsi que les justifications associées. Les choix effectués suivent les recommandations du NIST, en particulier dans le contexte de la cryptographie post-quantique.

== Tableau récapitulatif des paramètres

#table(
  columns: (2fr, 2fr, 2fr, 4fr),
  inset: 6pt,
  [*Composant*], [*Algorithme*], [*Taille / Paramètres*], [*Justification*],
  
    [Chiffrement des fichiers],
    [AES-256-GCM],
    [Clé : 256 bits],
    [Taille recommandée par le NIST pour assurer une sécurité de 128 bits face aux
    attaques quantiques (algorithme de Grover).]
  ,
  
    [Clé maîtresse (MEK)],
    [Aléatoire],
    [256 bits],
    [Taille suffisante pour dériver des clés de chiffrement symétriques sans affaiblir
    la sécurité globale du système.]
  ,
  
    [Dérivation par fichier],
    [HKDF-SHA-256],
    [Sortie : 256 bits],
    [HKDF permet une dérivation sûre à partir de la MEK, avec une sécurité effective
    de 128 bits dans un contexte post-quantique.]
  ,
  
    [Dérivation depuis mot de passe],
    [Argon2id],
    [Mémoire : configurable],
    [Argon2id est recommandé par le Password Hashing Competition et limite les attaques
    par force brute grâce à son caractère mémoire-difficile.]
  ,
  
    [Encapsulation de clé],
    [ML-KEM-1024],
    [Niveau de sécurité NIST 5],
    [Paramétrage offrant le niveau de sécurité le plus élevé défini par le NIST pour
    les algorithmes post-quantiques.]
  ,
  
    [Signature numérique],
    [ML-DSA-87],
    [Niveau de sécurité NIST 5],
    [Algorithme de signature post-quantique offrant une résistance maximale face aux
    attaques classiques et quantiques.]
  ,
  
    [Nonces AEAD],
    [AES-GCM],
    [96 bits],
    [Taille standard recommandée pour AES-GCM afin d’éviter les collisions de nonces.]
  
)

== Justification globale des paramètres

Les primitives symétriques utilisées dans le projet sont dimensionnées de manière à offrir une sécurité d’au moins 128 bits dans un contexte quantique, conformément aux recommandations du NIST. L’utilisation de clés de 256 bits pour AES et pour la MEK permet de compenser l’impact théorique de l’algorithme de Grover.

Les algorithmes asymétriques sont exclusivement post-quantiques et utilisent des paramètres correspondant au niveau de sécurité le plus élevé défini par le NIST (niveau 5). Ce choix vise à anticiper les menaces futures liées à l’émergence d’ordinateurs quantiques capables de casser les schémas cryptographiques classiques.

Enfin, les paramètres de dérivation et de hachage sont choisis afin de privilégier larésistance aux attaques hors ligne, tout en restant compatibles avec une exécutionréaliste sur une machine standard.

= Self-testing cryptographique

Afin de valider l’intégration correcte des primitives post-quantiques et des constructions associées, une commande dédiée de self-test a été implémentée (*crypto-selftest*). L’objectif est de détecter rapidement des erreurs d’implémentation (mauvais encodage, confusion de champs, tailles invalides) sans devoir passer par un scénario complet de chiffrement/déchiffrement de fichiers.

Le self-test exécute successivement trois vérifications :

- *Test KEM (ML-KEM-1024)* : génération d’une paire de clés, encapsulation d’un secret, puis décapsulation et comparaison des secrets obtenus. Le test est considéré réussi si les deux secrets (côté encapsulation et côté décapsulation) sont identiques.

- *Test signature (ML-DSA-87)* : génération d’une paire de clés, signature d’un message fixe, puis vérification de la signature à l’aide de la clé publique correspondante. Le test valide ainsi la cohérence entre les fonctions de signature et de vérification.

- *Test wrap/unwrap de la MEK* : génération d’une MEK aléatoire, encapsulation viaML-KEM-1024 pour obtenir un secret partagé, dérivation d’une clé de wrapping, puis chiffrement (wrap) et déchiffrement (unwrap) de la MEK via un schéma AEAD. Le test est considéré réussi si la MEK reconstruite après unwrap est identique à la MEK initiale.

Ce mécanisme de self-testing renforce la confiance dans l’implémentation en garantissant que les briques post-quantiques fonctionnent correctement et que les tailles de données manipulées respectent les spécifications (par exemple, la taille du ciphertext ML-KEM-1024 et celle du secret partagé).


= Bonus
== Chiffrement récursif
Afin de gérer des arborescences de fichiers réalistes (sous-dossiers imbriqués), le programme applique le chiffrement et le déchiffrement de manière récursive à partir d’un répertoire racine donné. Concrètement, l’outil parcourt l’ensemble des fichiers contenus dans le répertoire cible, quel que soit leur niveau de profondeur, et applique les opérations cryptographiques aux fichiers concernés.

Lors du parcours, les fichiers déjà chiffrés (suffixe *.enc*) sont ignorés afin d’éviter un double chiffrement. De même, les fichiers internes au fonctionnement du programme, tels que l’état persistant (*.caa_state*) ou le fichier de mot de passe simulé (*.server_password*), ne doivent pas être chiffrés afin de préserver la cohérence du système.

Un point essentiel concerne la dérivation des clés par fichier : la clé symétrique utilisée pour chiffrer un fichier est dérivée à partir de la MEK et du chemin relatif du fichier (depuis le répertoire racine). L’utilisation du chemin relatif garantit que la clé reste stable entre le chiffrement et le déchiffrement, indépendamment du chemin absolu de la machine d’exécution, et assure une séparation cryptographique entre des fichiers portant le même nom mais situés dans des répertoires différents.

Le chiffrement produit un fichier de sortie avec le suffixe *.enc*, conservé dans le même répertoire que le fichier original, ce qui permet de préserver la structure de l’arborescence tout en rendant explicite l’état “verrouillé” des fichiers.


= Utilisation de l’IA et état d’avancement du projet

Dans le cadre de ce projet, aucune décision cryptographique fondamentale ni aucune
architecture de sécurité n’ont été générées automatiquement par une intelligence
artificielle. Les choix relatifs aux algorithmes, aux paramètres cryptographiques et au
modèle de sécurité ont été réalisés manuellement, en s’appuyant sur les recommandations
officielles du NIST ainsi que sur les supports du cours.

L’intelligence artificielle a été utilisée ponctuellement comme outil d’assistance
technique, principalement pour la relecture de code, l’identification d’erreurs
d’implémentation et l’aide à la rédaction de certaines parties du rapport. Les échanges
avec l’IA ont servi de support de réflexion et de vérification, au même titre que des
discussions avec d’autres étudiants ou l’utilisation de documentation technique.

Il est important de noter que le projet doit être considéré comme un travail encore en
chantier. Si les constructions cryptographiques mises en œuvre sont solides et conformes
aux bonnes pratiques actuelles, certaines décisions d’implémentation ont été prises dans
un souci d’efficacité et de rapidité de développement plutôt que d’optimisation ou de
robustesse industrielle. En particulier, certaines pratiques (gestion simplifiée des
mots de passe, abstraction du serveur logique, absence de communication réseau réelle)
ne seraient pas acceptables dans un contexte de production.

Ces limitations sont assumées et correspondent à l’objectif pédagogique du projet,
dont la finalité est avant tout l’exploration des mécanismes cryptographiques
post-quantiques et de leur intégration dans une architecture cohérente, plutôt que la
réalisation d’un logiciel prêt à être déployé en environnement réel.


#pagebreak()
= Références

Cette section regroupe les principales références normatives, techniques et logicielles utilisées dans le cadre de ce projet.

== Références normatives (NIST)

- NIST, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*, SP 800-38D #link("https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf")
- NIST, *Post-Quantum Cryptography Standardization* #link("https://csrc.nist.gov/Projects/post-quantum-cryptography")
- NIST, *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* #link("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf")
- NIST, *Module-Lattice-Based Digital Signature Standard (ML-DSA)* #link("https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf")

== Références cryptographiques générales
- Password Hashing Competition, *Argon2 Specification*    #link("https://www.password-hashing.net/argon2-specs.pdf")
- RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*    #link("https://www.rfc-editor.org/rfc/rfc5869")
- RFC 4106, *The Galois/Counter Mode (GCM) of Operation*    #link("https://www.rfc-editor.org/rfc/rfc4106")

== Bibliothèques Rust utilisées
- *aes-gcm* — Implémentation AES-256-GCM    #link("https://docs.rs/aes-gcm")
- *argon2* — Implémentation Argon2id    #link("https://docs.rs/argon2")
- *hkdf* — Implémentation HKDF    #link("https://docs.rs/hkdf")
- *sha2* — Fonctions de hachage SHA-2    #link("https://docs.rs/sha2")
- *pqcrypto-mlkem* — Implémentation ML-KEM-1024    #link("https://docs.rs/pqcrypto-mlkem")
- *pqcrypto-mldsa* — Implémentation ML-DSA-87    #link("https://docs.rs/pqcrypto-mldsa")
- *pqcrypto-traits* — Traits communs post-quantiques    #link("https://docs.rs/pqcrypto-traits")
- *rand_core* — Génération de nombres aléatoires (OsRng)    #link("https://docs.rs/rand_core")
- *zeroize* — Effacement sécurisé de la mémoire    #link("https://docs.rs/zeroize")
- *serde* — Sérialisation des données    #link("https://docs.rs/serde")
- *pqcrypto-mldsa* — Implémentation ML-DSA-87    #link("https://docs.rs/pqcrypto-mldsa")
- *pqcrypto-traits* — Traits communs post-quantiques    #link("https://docs.rs/pqcrypto-traits")
- *rand_core* — Génération de nombres aléatoires (OsRng)    #link("https://docs.rs/rand_core")
- *zeroize* — Effacement sécurisé de la mémoire    #link("https://docs.rs/zeroize")
- *serde* — Sérialisation des données    #link("https://docs.rs/serde")
- *serde_json* — Sérialisation JSON #link("https://docs.rs/serde_json")
- *base64* — Encodage Base64 #link("https://docs.rs/base64")

