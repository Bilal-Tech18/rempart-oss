# Banc de test de l'audit

Il répond à une question : ce changement rend-il Rempart meilleur ? Chaque cas désigne une vraie faille, sa version avant et sa version après correction. Rempart doit la trouver avant et se taire après.

```bash
npm run bench -- --dry-run            # quelles failles sont dans un fichier qu'un audit lirait (gratuit)
npm run bench -- --repeat 3           # mesure complète, avec l'abonnement Claude
npm run bench -- --only ssrf          # quelques cas seulement
npm run bench:compare -- avant/report.json après/report.json
```

Gardez le `report.json` d'une mesure en 3 tours comme référence. Il est à refaire dès que les cas ou la notation changent.

Il faut `gitleaks`, `semgrep` et un accès `gh` aux dépôts des cas. Le code de ces dépôts est envoyé au moteur choisi, secrets repérés masqués.

## Ajouter un cas

Après un audit, donner son avis sur une alerte :

```bash
npm run bench:label -- rapport/findings.json IA3 fausse --id nom-du-cas --repo compte/depot --ref <commit audité>
npm run bench:label -- rapport/findings.json IA5 vraie --id nom-du-cas --repo compte/depot --ref <commit audité> --fixed <commit corrigé>
```

Un cas contient l'adresse du code et la description de la faille, jamais le code. N'ajoutez pas le projet d'un client sans son accord.

## Règles

- **Deux groupes.** « travail » sert à chercher des améliorations, « reserve » seulement à les valider. Les détails de la réserve sont dans un fichier à part, à ne jamais donner à qui propose un changement.
- **Notation verrouillée.** L'empreinte couvre les cas et la notation. Deux mesures d'empreintes différentes ne se comparent pas.
- **Trois répétitions au moins.** Seul un basculement de la majorité compte, le reste est du hasard.
- **Décision.** Une faille perdue ou un recul sur la réserve : refusé. Deux gains nets : accepté. Entre les deux : indécis. La fusion reste une décision humaine.

## Limites

- Aucun cas « travail » n'est livré : ajoutez les vôtres. La réserve vient de failles publiques : le modèle a pu lire l'avis de certaines pendant son entraînement.
- Le juge est lui aussi une IA. Relire `details-travail.json` quand un résultat surprend.
- Chaque cas impose le fichier à relire. « En audit réel » ne compte que les failles trouvées dans un fichier que Rempart choisirait lui-même.
- Une correction incomplète ne vaut pas « silence » : un tel cas ne doit avoir que sa version d'avant.
- Les autres alertes d'un fichier ne sont pas notées : personne n'a établi si elles sont vraies.
