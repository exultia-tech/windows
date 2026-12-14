# Deterministic, reproducible from-source Windows PE32+ builder for Exultia Daemon (Elastic-2.0).
param(
    [switch]$VerifyDeterminism,
    [switch]$WithCython
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:PYTHONHASHSEED = "0"
if (-not $env:SOURCE_DATE_EPOCH) { $env:SOURCE_DATE_EPOCH = "1765655651" }
$PythonBin = if ($env:PYTHON_BIN) { $env:PYTHON_BIN } else { "python" }

function Invoke-ReproBuild {
    param([string]$OutDir)
    $workDir = Join-Path ([System.IO.Path]::GetTempPath()) "exultia-win-repro-fixed"
    if (Test-Path $workDir) { Remove-Item -Recurse -Force $workDir }
    New-Item -ItemType Directory -Force -Path $workDir, $OutDir | Out-Null
    try {
        Copy-Item (Join-Path $RepoRoot "run.py") $workDir -Force
        Copy-Item (Join-Path $RepoRoot "exultia.spec") $workDir -Force
        Copy-Item (Join-Path $RepoRoot "exultia_cli") (Join-Path $workDir "exultia_cli") -Recurse -Force
        Get-ChildItem (Join-Path $workDir "exultia_cli") -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force

        Push-Location $workDir
        try {
            if ($WithCython) {
                $setupPy = @"
import glob
from setuptools import setup, Extension
from setuptools.command.build_ext import build_ext
from Cython.Build import cythonize
from Cython.Compiler import Options

Options.docstrings = False

class DeterministicBuildExt(build_ext):
    def build_extensions(self):
        ctype = getattr(self.compiler, 'compiler_type', '')
        for ext in self.extensions:
            if ctype == 'msvc':
                ext.extra_compile_args = ['/O2', '/Brepro']
                ext.extra_link_args = ['/Brepro']
            else:
                ext.extra_compile_args = ['-O2', '-g0', '-frandom-seed=exultia']
        super().build_extensions()

modules = sorted(f for f in glob.glob('exultia_cli/*.py') if not f.endswith('__init__.py') and not f.endswith('__main__.py'))
extensions = [
    Extension(
        f.replace('/', '.').replace('\\', '.')[:-3],
        [f],
        define_macros=[('CYTHON_WITHOUT_ASSERTIONS', '1')],
    )
    for f in modules
]
setup(
    name='exultia_cli_native',
    cmdclass={'build_ext': DeterministicBuildExt},
    ext_modules=cythonize(
        extensions,
        nthreads=1,
        compiler_directives={'language_level': '3', 'emit_code_comments': False, 'embedsignature': False},
    ),
)
"@
                Set-Content -Path (Join-Path $workDir "setup_c.py") -Value $setupPy -Encoding UTF8
                & $PythonBin setup_c.py build_ext --inplace | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "Cython build_ext failed with exit code $LASTEXITCODE" }
                Get-ChildItem "exultia_cli\*.py" | Where-Object { $_.Name -ne "__init__.py" } | ForEach-Object {
                    Remove-Item $_.FullName -Force
                    $cPath = [System.IO.Path]::ChangeExtension($_.FullName, ".c")
                    if (Test-Path $cPath) { Remove-Item $cPath -Force }
                }
            }
            & $PythonBin -m PyInstaller --clean --noconfirm --distpath (Join-Path $workDir "dist") --workpath (Join-Path $workDir "pyi") exultia.spec | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
        } finally {
            Pop-Location
        }
        $dstExe = Join-Path $OutDir "exultia.exe"
        Copy-Item (Join-Path $workDir "dist\exultia.exe") $dstExe -Force
        return (Get-FileHash $dstExe -Algorithm SHA256).Hash.ToLower()
    } finally {
        Remove-Item -Recurse -Force $workDir -ErrorAction SilentlyContinue
    }
}

Write-Host "[repro-win] Building with SOURCE_DATE_EPOCH=$($env:SOURCE_DATE_EPOCH) PYTHONHASHSEED=$($env:PYTHONHASHSEED)..." -ForegroundColor Cyan
$sum1 = Invoke-ReproBuild -OutDir (Join-Path $RepoRoot "dist")
Write-Host "[repro-win] Build 1 SHA-256: $sum1  (dist\exultia.exe)" -ForegroundColor Green

if ($VerifyDeterminism) {
    $cmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("exultia-win-cmp-" + [guid]::NewGuid().ToString("N"))
    $sum2 = Invoke-ReproBuild -OutDir $cmpDir
    Remove-Item -Recurse -Force $cmpDir -ErrorAction SilentlyContinue
    Write-Host "[repro-win] Build 2 SHA-256: $sum2" -ForegroundColor Cyan
    if ($sum1 -ne $sum2) {
        Write-Error "Non-deterministic Windows build output ($sum1 != $sum2)"
        exit 1
    }
    Write-Host "[PASS] Deterministic Windows double-build SHA-256 identical: $sum1" -ForegroundColor Green
}
