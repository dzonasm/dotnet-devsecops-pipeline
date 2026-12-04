# dotnet-devsecops-pipeline

Kursinio darbo praktinė dalis: automatizuoto saugumo testavimo integravimas į
.NET programinės įrangos kūrimo ciklą taikant DevSecOps principus.

> ⚠️ **DĖMESIO / DISCLAIMER**
> Ši saugykla sąmoningai turi pažeidžiamumų ir netikrų (placeholder) raktų,
> skirtų TIK edukaciniam saugumo įrankių testavimui. **Nediegti į produkciją,
> nenaudoti realioje aplinkoje.** Visi „raktai" ir slaptažodžiai yra išgalvoti.
> This repository is **intentionally vulnerable** and contains fake/placeholder
> secrets for educational DevSecOps testing only. **Do not deploy.**

## Struktūra

```
src/TodoApi/            Minimali, sąmoningai pažeidžiama ASP.NET Core Web API
ground-truth/           Žinomų pažeidžiamumų manifestas (eksperimento pagrindas)
.github/workflows/      DevSecOps pipeline (build + SAST + secrets + SCA)
scripts/                Rezultatų suvedimas pagal rodiklius
results/                Eksperimento rezultatai (CSV, grafikai)
```

## Pipeline

Kiekvieno `push` metu `.github/workflows/devsecops.yml` paleidžia:

| Job | Įrankis | Kategorija | Rezultatas |
|-----|---------|-----------|------------|
| `build`   | dotnet  | — | `packages.lock.json` |
| `secrets` | Gitleaks | slapti raktai | `gitleaks-report.json` |
| `sca`     | Trivy    | priklausomybės | `trivy-report.json` |
| `sast`    | SonarCloud | kodo kokybė | SonarCloud dashboard |

## SonarCloud aktyvavimas

`sast` job'as pasileidžia tik nustačius šiuos kintamuosius repo nustatymuose:
- **Secret:** `SONAR_TOKEN`
- **Variables:** `SONAR_ORG`, `SONAR_PROJECT_KEY`

## Rezultatų suvedimas

```
python scripts/aggregate_metrics.py \
    --ground-truth ground-truth/vulnerabilities.json \
    --gitleaks gitleaks-report.json \
    --trivy trivy-report.json \
    --sonar sonar-issues.json \
    --out results/metrics.csv
```

Rodikliai: aptikimo aprėptis, radinių skaičius, klaidingi aliarmai,
signalo–triukšmo santykis.
