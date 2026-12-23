# ShellHunter

**Auteur : Fabrice Faniry RANDT** · version 2.0

Scanner statique en Python qui recherche des payloads, reverse shells, webshells et shellcodes dans des fichiers de toute extension. Il utilise uniquement la bibliothèque standard, sans framework ni API externe. Les fichiers analysés ne sont jamais exécutés.

## Prérequis

Python 3.8 ou plus récent (recommandé). Aucune installation de paquet.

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
| Reverse shells | bash, netcat, socat, Python, PHP, Perl/Ruby, PowerShell |
| Webshells et droppers | `eval($_POST…)`, `curl … \| sh`, code encodé puis exécuté |
| Shellcode | Shikata Ga Nai, décodeurs XOR, `block_api`, ROR13, `execve /bin/sh`, NOP |
| Android | permissions sensibles, chargement dynamique de code |
| PDF | JavaScript, `/Launch`, actions automatiques |
| Dissimulation | extension trompeuse, données après une image, packer probable |

Avant d'appliquer les règles, le scanner explore les archives ZIP/APK, les flux PDF compressés, gzip, base64, hexadécimal, URL, UTF-16, les chaînes concaténées et le XOR à clé de 1 à 4 octets.

## Résultats

| Score | Verdict |
|---|---|
| 75 à 100 | MALVEILLANT PROBABLE |
| 35 à 74 | SUSPECT |
| 0 à 34 | RIEN DÉTECTÉ |

Le score correspond à l'alerte la plus forte, plus 25 % des autres, plafonné à 100. Chaque règle n'est signalée qu'une fois par fichier, à sa première occurrence.

Code de sortie : `1` si un fichier atteint 35 points, si une erreur survient ou si la commande est incorrecte, sinon `0`.

## Limites de sécurité du scan

Valeurs modifiables au début du script : 50 Mo lus par fichier, 20 Mo par élément décompressé, 200 Mo décompressés au total, profondeur 4 et 2 000 éléments.

## Limites de détection

- « RIEN DÉTECTÉ » ne garantit pas qu'un fichier est sûr.
- Des faux positifs sont possibles (outils d'administration, cours de sécurité, ce scanner lui-même).
- Le XOR n'est retrouvé que si le contenu inclut un texte de la liste `MARKERS`.
- La charge cachée par Shikata Ga Nai n'est pas déchiffrée.
- RAR, 7z, PDF chiffrés, AES, RC4 et packers (ex. Jiagu) ne sont pas décodés.

## Personnalisation

Ajoutez une règle dans `RULES` (texte, casse ignorée) ou `SHELLCODE` (octets bruts) sous la forme `(nom, score, expression_régulière)`. Testez-la ensuite sur des fichiers sains pour repérer les faux positifs.

## Bon usage

Outil défensif et pédagogique, qui complète un antivirus sans le remplacer. Analysez les fichiers douteux dans un environnement isolé et ne les ouvrez pas.

## Developper 

Fabrice Faniry RANDT