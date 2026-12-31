# Rempart

Audit de code, leurres et protection en production contre les attaques menées par une IA (type ARTEX) ou par un humain. TypeScript, pour Express et NestJS.

**État : prototype 0.1.** Testé en labo avec du trafic scripté, jamais face à ARTEX ni en production. Commencer en mode `monitor`. Revue IA : `claude` essayé sur une petite app piégée et deux vrais projets ; `codex` et `api` jamais essayés avec le vrai modèle.

## 1. Audit de code

```bash
npm ci && npm run build
node dist/src/audit/cli.js ../mon-projet         # scanners seuls
node dist/src/audit/cli.js ../mon-projet --ai claude   # + IA, abonnement Claude (Claude Code)
node dist/src/audit/cli.js ../mon-projet --ai codex    # + IA, abonnement ChatGPT (Codex)
node dist/src/audit/cli.js ../mon-projet --ai api      # + IA, API Anthropic facturée
```

**Seulement les changements :** `--diff main` limite l'audit aux fichiers modifiés depuis que la branche a quitté `main`, y compris ce qui n'est pas commité. L'IA reçoit aussi la différence, donc elle voit un contrôle supprimé. Chaque faille indique si elle touche une ligne modifiée. Deux limites : les fichiers qui **utilisent** le code modifié ne sont pas relus eux-mêmes, et un fichier supprimé est seulement signalé. Pour une CI, récupérer l'historique (`fetch-depth: 0`).

**Dans GitHub :** chaque audit écrit aussi `resume-pr.md`, prêt à publier en commentaire de pull request, et `rempart.sarif` pour l'onglet Security. Exemple de workflow : [docs/github.md](docs/github.md).

**Politique d'accès :** `--policy` déduit du code qui a le droit de faire quoi, puis cherche les voies qui contournent ces règles : confirmation qui valide autre chose, règle automatique, export. Un appel de plus par fichier relu, à garder pour un audit approfondi.

**Projets liés :** `--with ../site` donne à la contre-vérification le code d'un autre projet, celui qui appelle cette API par exemple. Rempart y cherche les appels aux routes en cause et les contrôles d'accès autour. L'autre projet n'est pas audité, mais des extraits partent aussi chez le fournisseur d'IA, secrets repérés masqués : il faut l'accord de son propriétaire.

**Relecture des patchs :** un second passage cherche si chaque patch ferme vraiment la faille et ne casse rien, sans l'exécuter. Un patch qui casse le code est retiré, un patch incomplet est signalé comme tel. `--no-verify` la désactive aussi.

**Comparaison des droits :** une fois les fichiers relus un par un, l'IA reçoit un résumé de toutes les routes, actions et services, et cherche celles qui contrôlent moins que les autres sur la même ressource. Chaque écart doit citer les deux extraits, puis passe la contre-vérification. Compter 1 à 6 appels par audit ; `--no-rights` la désactive.

**Entrées non filtrées :** en plus des règles publiques de Semgrep, des règles maison cherchent les valeurs reçues qui finissent dans du HTML, du SQL ou la base.

| Où | Ce qui est signalé |
|---|---|
| React, Next.js, JavaScript | HTML brut (`dangerouslySetInnerHTML`, `innerHTML`), lien venant d'un profil |
| Svelte, Blade, EJS, Handlebars, JSP | affichage sans échappement |
| Express, NestJS, Prisma, TypeORM, Knex, Laravel, JSP | requête SQL construite en y collant une valeur |
| Express + MongoDB | filtre qui accepte un objet à la place d'un texte |
| Express, NestJS, Next.js | corps de requête écrit en base sans tri, ou sans schéma |
| NestJS | DTO sans `ValidationPipe`, ou `ValidationPipe` sans DTO |

Vue, Angular, Django, Flask, FastAPI et Spring sont couverts par les règles publiques. Ces alertes sont à vérifier : une règle voit qu'une valeur est collée, pas toujours d'où elle vient. Une validation faite dans un service injecté n'est pas suivie.

**Ne plus revoir une alerte déjà jugée :**

```bash
rempart decide . IA3 fausse --raison "Le contrôle est fait par le proxy"
rempart decide . IA7 acceptee --raison "Outil interne, risque accepté"
```

La décision est écrite dans `.rempart/decisions.json`, à commiter avec le code. L'alerte passe alors dans « Déjà jugées par une personne », jamais effacée. Elle revient si la fonction concernée change, si le code qui la bloquait disparaît, si elle devient plus grave, ou si une nouvelle CVE touche la dépendance. Avec `--diff`, seules les décisions déjà présentes dans la branche de base comptent : une pull request ne peut pas faire taire les alertes sur son propre code. Limite : un contrôle retiré dans un **autre** fichier n'est vu que s'il avait servi de preuve.

Outils à installer : [Semgrep](https://semgrep.dev/docs/getting-started/), [Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://trivy.dev). Un outil absent est signalé dans le rapport, jamais ignoré en silence.

Le dossier `rempart-report/` contient `rapport-technique.md`, `rapport-client.md`, `findings.json`, `frise.html` et `patches/`. Ne pas le publier : il décrit des failles.

`frise.html` montre où est passé le temps : une barre par scanner et par appel à l'IA, avec les tokens, les nouveaux essais et les échecs. Page autonome, sans script.

Avec `--ai` :
- un appel raté est réessayé deux fois. Si l'audit s'arrête (coupure, limite de l'abonnement), **relancer la même commande le reprend** : les réponses déjà reçues sont gardées 7 jours dans `~/.cache/rempart`, hors du dépôt audité, puis effacées dès que l'audit est complet. Elles citent du code du projet. Un fichier modifié entre-temps est relu ;
- des fichiers de code sont **envoyés à Anthropic ou à OpenAI**. Demander l'accord du client avant d'auditer son code. Avec `api`, Claude Opus 5.6 impose une conservation de 30 jours ; avec un abonnement, les réglages du compte s'appliquent ;
- `claude` et `codex` utilisent la connexion de la CLI (`claude`, puis `/login`, ou `codex login`) et ignorent les clés API de l'environnement. Ils consomment le quota de l'abonnement ;
- un abonnement sert à **son propre usage**. Pour un service vendu à des clients ou une CI, prendre `api` ;
- côté Claude, l'IA n'a aucun outil. Côté Codex, elle est en lecture seule, mais **peut encore lire les fichiers de la machine** : pour du code non fiable, préférer `claude` ;
- les lignes où Gitleaks repère un secret, ou Rempart un mot de passe en clair, sont masquées. La revue est annulée si Gitleaks n'a pas tourné. Un secret qu'aucun des deux ne reconnaît serait envoyé ;
- les failles de l'IA qui ont la même cause sont regroupées en un seul résultat, qui cite les autres emplacements ;
- une faille dont la preuve n'est pas retrouvée mot pour mot dans le fichier reste « à vérifier » ;
- avec `--double`, les 30 fichiers les plus sensibles sont relus une seconde fois pour chercher ce que la première a manqué. Le résultat est plus régulier, mais les alertes sont bien plus nombreuses ;
- une seconde passe tente de réfuter chaque faille et cherche qui peut l'exploiter : exploitable, latente, réfutée ou incertaine. Elle allonge nettement la durée et la consommation, `--no-verify` la désactive. Elle lit aussi les schémas Prisma et la configuration du proxy (Caddyfile, nginx.conf) ;
- chaque patch est vérifié avec `git apply --check`, mais jamais appliqué ni testé. À relire.

Authentification pour `api` : `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`

### Depuis Claude Code ou Codex

`skills/rempart/SKILL.md` apprend à l'agent à lancer l'audit. Depuis ce dossier, après `npm run build && npm link` :

```bash
mkdir -p ~/.claude/skills ~/.agents/skills
ln -s "$PWD/skills/rempart" ~/.claude/skills/rempart   # Claude Code
ln -s "$PWD/skills/rempart" ~/.agents/skills/rempart   # Codex
```

## 2. Protection et leurres

```ts
import { createGuard, installNest } from "rempart";

const guard = createGuard({
  mode: "monitor",                       // puis "enforce" une fois les alertes vérifiées
  secret: process.env.REMPART_SECRET,    // 32 caractères ou plus
  onEvent: (e) => logger.warn(e),
});

// Express : après les parsers, avant les routes
app.set("trust proxy", 1);
app.use(express.json(), guard.middleware);

// NestJS (adaptateur Express) : avant listen()
app.set("trust proxy", 1);
installNest(app, guard);
```

> **Derrière un proxy, régler `trust proxy` correctement.** Sinon tous les visiteurs partagent l'IP du proxy, et un seul attaquant peut faire bloquer tout le monde.

| Signal | Score |
|---|---|
| Clé piégée utilisée | 100 |
| Leurre visité (`/.env`, `/admin-legacy`, `/api/internal/v1`) | 40 |
| 3 charges suspectes sur une route, 60 chemins ou 25 erreurs 4xx par minute | 30 |
| 10 identifiants refusés ou absents sur une même route en 10 minutes | 35 |
| 30 identifiants différents sur une même route en 10 minutes | 25 |
| Charge d'attaque, outil offensif déclaré | 25 |

Alerte à 25, ralentissement à 60, blocage de 15 minutes à 100. Une requête lancée par un site tiers (`Sec-Fetch-Site: cross-site`) compte pour un quart et ne bloque jamais son auteur, qui peut être un innocent : au pire, il est ralenti. Un attaquant peut forger cet en-tête et éviter ainsi le blocage, pas le ralentissement ni le refus des clés piégées. Le score baisse de moitié toutes les 10 minutes. `guard.blocked()` liste les blocages et `guard.unblock(acteur)` en annule un.

**Attaque répartie sur plusieurs IP :** si 8 acteurs différents envoient une charge d'attaque sur la même route en 10 minutes, toute requête **portant une charge** y est refusée pendant 10 minutes, même depuis une IP neuve. Les autres requêtes passent. Un événement `campaign` prévient une seule fois.

Les leurres ne donnent accès à rien. Vérifier que leurs chemins n'existent pas dans l'application, ou passer `decoys: false`. Aucun LLM n'intervient dans le traitement des requêtes.

## 3. Labo

`npm run lab` rejoue des attaques et du trafic légitime scriptés sur 127.0.0.1.

## Limites connues

- **Une IP différente par requête** : les 7 premières attaques passent, et changer de route à chaque fois évite le regroupement. Une charge placée dans le chemin échappe aussi au regroupement.
- **IDOR** : seule l'énumération d'identifiants est signalée, jamais bloquée, car un catalogue se parcourt de la même façon. Un accès isolé à la donnée d'un autre reste invisible : c'est le rôle de l'audit et des tests.
- L'état est en mémoire, par processus : pas de partage entre plusieurs instances.
- La détection par motifs se contourne : sur 24 charges SQL et XSS jamais vues pendant sa mise au point, elle en reconnaît 12. Elle peut aussi réagir à du code collé dans un texte (JSX, SQL) : laisser le mode `monitor` sur un site où l'on publie du code, ou utiliser `ignorePaths`. Elle complète les requêtes préparées et les contrôles d'accès, sans les remplacer.
- L'IA relit chaque fichier avec ses fichiers liés, dans une limite de taille. Une faille répartie plus loin, ou un service injecté en paramètre, peut lui échapper.
- « Confirmé » signifie que l'IA a cité un chemin d'exploitation dans le code, pas que la faille a été exploitée. Avec `--no-verify`, cela signifie seulement que l'extrait existe.

## Mesurer un changement

Un [banc de test](docs/banc.md) rejoue de vraies failles, avant et après correction, pour savoir si un changement améliore l'audit.

Les cas livrés sont 12 failles publiques déjà corrigées (avis de sécurité GitHub). Sur ces projets jamais vus, l'audit en trouve en moyenne 7,3 sur 12, mesuré sur 3 tours : il aide à relire, il ne remplace pas une relecture humaine.

## Licence

[Apache 2.0](LICENSE). Les outils appelés (Semgrep, Gitleaks, Trivy) et leurs règles gardent leur propre licence : les règles `p/default` de Semgrep sont réservées à un usage interne.
