# Run in the repository. No secrets are hardcoded. Install dependencies explicitly if needed.
param(
  [switch]$Guided,
  [switch]$Install,
  [string]$Python = "python"
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
  if ($Install) {
    & $Python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed" }
  }
  & $Python -c "import mcp, z3, spacy, cryptography, httpx"
  if ($LASTEXITCODE -ne 0) { throw "Missing dependencies. Rerun with -Install or use a prepared environment." }
  $Stamp = Get-Date -Format "yyyyMMdd-HHmmss-fff"
  $Workspace = Join-Path $Root "policy-state/demo-$Stamp"
  $DemoArgs = @("demo/showcase.py", "--workspace", $Workspace)
  if ($Guided) { $DemoArgs += "--guided" }
  & $Python @DemoArgs
  $Code = $LASTEXITCODE
  Write-Host "Demo evidence: $Workspace"
  exit $Code
} finally { Pop-Location }
