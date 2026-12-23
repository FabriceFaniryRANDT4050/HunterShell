

# ShellHunter

**Auteur : Fabrice Faniry RANDT** · version 2.1

Scanner statique en Python qui recherche des payloads, reverse shells, webshells et shellcodes dans des fichiers de toute extension. Il utilise uniquement la bibliothèque standard, sans framework ni API externe. Les fichiers analysés ne sont jamais exécutés.

## Prérequis et dépendances

* **Python :** version **3.8 ou plus récente** (recommandé).
* **Dépendances externes :** **Aucune.** Aucun paquet tiers (`pip install`) n'est requis.
* **Modules de la bibliothèque standard utilisés :** `base64`, `binascii`, `codecs`, `collections`, `io`, `json`, `logging`, `math`, `os`, `re`, `struct`, `sys`, `time`, `urllib.parse`, `zipfile`, `zlib`.

*(Optionnel : un fichier `requirements.txt` vide ou contenant uniquement des commentaires peut être conservé pour la compatibilité avec les outils de déploiement CI/CD.)*

## Utilisation

```bash
python shellhunter.py                             # mode interactif
python shellhunter.py fichier.apk                 # un fichier
python shellhunter.py dossier/ --no-color         # sans couleurs
python shellhunter.py dossier/                    # un dossier et ses sous-dossiers
python shellhunter.py dossier/ -v                 # affiche les étapes (stderr)
python shellhunter.py dossier/ --log=scan.log     # enregistre le journal
python shellhunter.py dossier/ --json             # résultat en JSON
```

Le fichier journal doit être placé hors de la cible analysée.

## Ce qui est détecté

| Catégorie | Exemples |
|---|---|
| Reverse shells | bash, netcat, socat, OpenSSL, Telnet, AWK, Python, PHP, Perl/Ruby, Node.js, Lua, PowerShell |
| Webshells et droppers | `eval($_POST…)`, `curl … \| sh`, LOLBins (`mshta`, `certutil`), contournement AMSI |
| Shellcode | Shikata Ga Nai, `call4_dword_xor`, `alpha_mixed`, `block_api`, ROR13, `execve /bin/sh` (x64/ARM), Egg Hunter |
| Exécutables PE / ELF | Sections/segments mémoire RWX, packers (`UPX`, `.vmp`), APIs d'injection (`VirtualAllocEx`, `memfd_create`) |
| Android et Office | Permissions sensibles, `DexClassLoader`, macros VBA (`vbaProject.bin`) |
| PDF et raccourcis | JavaScript, `/Launch`, actions automatiques, fichiers `.lnk` |
| Dissimulation | Double extension trompeuse, données après une image, entropie locale isolée, chaînes inversées ou `chr()` |

Avant d'appliquer les règles, le scanner explore les archives ZIP/APK/Office, les flux PDF compressés, gzip, base64, hexadécimal, URL, UTF-16, ROT13, les chaînes concaténées et le XOR à clé de 1 à 4 octets.

## Résultats

| Score | Verdict |
|---|---|
| 75 à 100 | MALVEILLANT PROBABLE |
| 35 à 74 | SUSPECT |
| 0 à 34 | RIEN DÉTECTÉ |

Le score correspond à l'alerte la plus forte, plus 25 % des autres, plafonné à 100, avec une atténuation automatique des faux positifs lorsque des métadonnées ou licences légitimes sont détectées. Chaque règle n'est signalée qu'une fois par fichier, à sa première occurrence.

Code de sortie : `1` si un fichier atteint 35 points, si une erreur survient ou si la commande est incorrecte, sinon `0`.

## Limites de sécurité du scan

Valeurs modifiables au début du script : 50 Mo lus par fichier, 20 Mo par élément décompressé, 200 Mo décompressés au total, profondeur 4 et 2 000 éléments.

## Limites de détection

- « RIEN DÉTECTÉ » ne garantit pas qu'un fichier est sûr.
- Des faux positifs restent possibles (outils d'administration avancés, cours de sécurité, ce scanner lui-même).
- Le XOR n'est retrouvé que si le contenu inclut un texte de la liste `MARKERS`.
- La charge cachée par Shikata Ga Nai n'est pas déchiffrée.
- RAR, 7z, PDF chiffrés, AES, RC4 et certains packers complexes ne sont pas décodés.

## Personnalisation

Ajoutez une règle dans `RULES` (texte, casse ignorée) ou `SHELLCODE` (octets bruts) sous la forme `(nom, score, expression_régulière)`. Testez-la ensuite sur des fichiers sains pour repérer les faux positifs.

## Bon usage

Outil défensif et pédagogique, qui complète un antivirus sans le remplacer. Analysez les fichiers douteux dans un environnement isolé et ne les ouvrez pas.

## Développeur

Fabrice Faniry RANDT
