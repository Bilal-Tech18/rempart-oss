# Auditer chaque pull request

Exemple à adapter, **pas encore exécuté dans GitHub Actions**.

```yaml
name: rempart
on: pull_request            # jamais pull_request_target : le code de la PR n'est pas fiable
permissions:
  contents: read
  pull-requests: write
jobs:
  audit:
    # Une PR venue d'un fork n'a pas accès aux secrets.
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v4
        with: { path: projet, fetch-depth: 0, persist-credentials: false }
      - uses: actions/checkout@v4
        with: { repository: Bilal-Tech18/rempart-oss, path: rempart, persist-credentials: false }
      # Installer ici semgrep, gitleaks et trivy, à une version figée.
      - run: npm ci --ignore-scripts && npm run build
        working-directory: rempart
      - run: node rempart/dist/src/audit/cli.js projet --diff "origin/$BASE" --ai api --out rapport
        env:
          BASE: ${{ github.base_ref }}
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      - if: always()             # met à jour le commentaire précédent, sinon en crée un
        run: gh pr comment "$PR" --repo "$REPO" --edit-last --body-file rapport/resume-pr.md || gh pr comment "$PR" --repo "$REPO" --body-file rapport/resume-pr.md
        env: { GH_TOKEN: "${{ github.token }}", PR: "${{ github.event.pull_request.number }}", REPO: "${{ github.repository }}" }
```

- La CI passe par une clé d'API, pas par un abonnement.
- L'audit renvoie 1 si une faille critique ou élevée est confirmée : la vérification devient rouge.
- **Dépôt public :** ne pas publier `resume-pr.md`, il décrit des failles non corrigées.
- `rempart.sarif` s'envoie avec `github/codeql-action/upload-sarif`. Sur un dépôt privé, l'onglet Security demande une offre GitHub payante.
