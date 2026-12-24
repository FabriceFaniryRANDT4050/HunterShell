![alt text](image.png)

# ShellHunter

**Auteur : Fabrice Faniry RANDT** · version 2.5

Scanner statique en Python qui recherche des payloads, reverse shells, webshells et shellcodes dans des fichiers de toute extension. Il utilise uniquement la bibliothèque standard, sans framework ni API externe. Les fichiers analysés ne sont jamais exécutés.

## Prérequis et dépendances

* **Python :** version **3.9 ou plus récente**.
* **Dépendances externes :** **aucune**. Aucun paquet tiers (`pip install`) n'est requis.
* **Modules de la bibliothèque standard utilisés :** `ast`, `base64`, `binascii`, `codecs`, `collections`, `hashlib`, `io`, `json`, `logging`, `math`, `os`, `re`, `struct`, `sys`, `time`, `tokenize`, `urllib.parse`, `warnings`, `zipfile`, `zlib` (et `unittest`, `tempfile` pour les tests).

## Utilisation

```bash
python shellhunter.py                             # mode interactif
python shellhunter.py fichier.apk                 # un fichier
python shellhunter.py dossier/                    # un dossier et ses sous-dossiers
python shellhunter.py dossier/ --no-color         # sans couleurs
python shellhunter.py dossier/ -v                 # affiche les étapes (stderr)
python shellhunter.py dossier/ --log=scan.log     # enregistre le journal
python shellhunter.py dossier/ --json             # résultat en JSON
python shellhunter.py dossier/ --hashes=liste.txt # empreintes de malwares connus
python -m shellhunter dossier/                    # lancement comme paquet
python -m unittest discover tests                 # tests
```

Le fichier journal doit être placé hors de la cible analysée.

La liste d'empreintes contient un SHA-256 par ligne, suivi ou non d'un nom. Les lignes commençant par `#` sont ignorées. Aucune liste n'est fournie.

## Ce qui est détecté

| Catégorie | Exemples |
|---|---|
| Reverse shells | bash, netcat, socat, OpenSSL, Telnet, AWK, Python, PHP, Perl/Ruby, Node.js, Lua, PowerShell |
| Webshells et droppers | `eval($_POST…)`, `curl … \| sh`, LOLBins (`mshta`, `certutil`), contournement AMSI |
| Python (analyse AST) | `getattr(__builtins__, …)`, alias, imports cachés, noms masqués, `eval`/`exec` de contenu décodé |
| Shellcode | Shikata Ga Nai, `call4_dword_xor`, `alpha_mixed`, `block_api`, ROR13, `execve /bin/sh` (x64/ARM), Egg Hunter |
| Exécutables PE / ELF | Sections/segments RWX, packers (`UPX`, `.vmp`), table d'imports PE (`VirtualAllocEx`…), symboles ELF (`memfd_create`…) |
| Android et Office | Permissions sensibles, `DexClassLoader`, macros VBA (`vbaProject.bin`) |
| PDF | JavaScript, `/Launch`, actions automatiques |
| Dissimulation | Double extension, extension trompeuse (dont `.lnk`), données après une image, entropie locale isolée, chaînes inversées ou `chr()` |
| Malwares connus | Empreinte SHA-256 présente dans la liste fournie (score 100) |

Le scanner explore aussi les archives ZIP/APK/Office, les flux PDF compressés, gzip, base64, hexadécimal, URL, UTF-16, ROT13, les chaînes concaténées et le XOR à clé de 1 à 4 octets.

Pour un fichier Python 3 valide, les commentaires sont retirés avant l'application des signatures, sauf si le script relit son propre source.

## Résultats

| Score | Verdict |
|---|---|
| 75 à 100 | MALVEILLANT PROBABLE |
| 35 à 74 | SUSPECT |
| 0 à 34 | RIEN DÉTECTÉ |

Le score correspond à l'alerte la plus forte, plus 25 % des autres, plafonné à 100. Une alerte faible isolée (moins de 35) reste plafonnée à 30. Les licences ou noms d'éditeurs présents dans un fichier ne réduisent pas le score. Chaque règle n'est signalée qu'une fois par fichier, à sa première occurrence.

Code de sortie : `1` si un fichier atteint 35 points, si une erreur survient ou si la commande est incorrecte, sinon `0`.

## Limites de sécurité du scan

Valeurs modifiables dans `shellhunter/config.py` : analyse approfondie en mémoire jusqu'à 50 Mio ; au-delà, scan en flux avec mémoire bornée, jusqu'à 200 Go (200 000 000 000 octets). Le scan en flux recherche les signatures et shellcodes sur tout le contenu pris en charge, calcule le SHA-256 complet et vérifie l'entropie par échantillonnage ; il ne décode pas récursivement les contenus et n'analyse pas les structures internes des archives. Une alerte signale cette analyse approfondie limitée. Au-delà de 200 Go, seule cette limite est scannée, mais le SHA-256 reste calculé sur tout le fichier.

Les limites des conteneurs restent de 20 Mo par élément décompressé, 200 Mo décompressés au total, profondeur 4 et 2 000 éléments. L'analyse AST se limite à 2 Mo (`AST_MAX` dans `analyse_ast.py`).

## Limites de détection

- « RIEN DÉTECTÉ » ne garantit pas qu'un fichier est sûr.
- Des faux positifs restent possibles (outils d'administration, cours de sécurité, ce scanner lui-même). La règle d'entropie locale signale aussi certains exécutables légitimes.
- Les signatures lisent les chaînes et les docstrings. Les fichiers Python 2 ou invalides sont analysés commentaires compris.
- L'analyse AST ne reconstitue pas les noms construits à l'exécution.
- L'empreinte SHA-256 ne reconnaît que les fichiers strictement identiques.
- Le XOR n'est retrouvé que si le contenu inclut un texte de la liste `MARKERS`.
- La charge cachée par Shikata Ga Nai n'est pas déchiffrée.
- RAR, 7z, PDF chiffrés, AES, RC4 et certains packers complexes ne sont pas décodés.

## Organisation du code

| Fichier (`shellhunter/`) | Rôle |
|---|---|
| `cli.py` | Ligne de commande |
| `moteur.py` | Analyse d'un fichier et score |
| `scanner.py` | Enchaînement des analyses |
| `regles.py` | Signatures, shellcodes et marqueurs |
| `analyse_ast.py` | Analyse AST Python |
| `pe.py`, `elf.py` | Binaires Windows et Linux |
| `decodage.py` | XOR et désobfuscation |
| `conteneurs.py` | ZIP, PDF, images |
| `empreintes.py` | Liste SHA-256 |
| `affichage.py` | Sortie console |
| `types_fichiers.py`, `outils.py` | Types de fichiers, entropie, décompression |
| `config.py`, `journal.py` | Constantes et journalisation |

## Personnalisation

Ajoutez une règle dans `RULES` (texte, casse ignorée) ou `SHELLCODE` (octets bruts) de `shellhunter/regles.py`, sous la forme `(nom, score, expression_régulière)`. Ajoutez un test dans `tests/` et vérifiez les faux positifs sur des fichiers sains.

## Bon usage

Outil défensif et pédagogique, qui complète un antivirus sans le remplacer. Analysez les fichiers douteux dans un environnement isolé et ne les ouvrez pas.

## Développeur

Fabrice Faniry RANDT