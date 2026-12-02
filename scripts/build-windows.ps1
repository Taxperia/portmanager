param(
    [string]$Python = 'python',
    [string]$InnoSetup = 'ISCC.exe'
)

$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    & $Python -m PyInstaller --noconfirm --onedir --name PortManager --add-data 'static:static' run.py
    if ($LASTEXITCODE) { throw 'PyInstaller build failed.' }

    $appDir = 'dist/PortManager'
    Copy-Item LICENSE (Join-Path $appDir 'LICENSE.txt')
    $pythonRoot = & $Python -c "import sys; print(sys.base_prefix)"
    if ($LASTEXITCODE) { throw 'Could not find the Python runtime.' }
    Copy-Item (Join-Path $pythonRoot 'LICENSE.txt') (Join-Path $appDir 'Python-LICENSE.txt')

    $sitePackages = & $Python -c "import sysconfig; print(sysconfig.get_path('purelib'))"
    if ($LASTEXITCODE) { throw 'Could not find the installed Python dependencies.' }
    $noticePath = Join-Path $appDir 'Third-Party-Licenses.txt'
    'PortManager dependency licenses' | Set-Content -Encoding utf8 $noticePath
    foreach ($distribution in Get-ChildItem $sitePackages -Directory -Filter '*.dist-info' | Sort-Object Name) {
        foreach ($license in Get-ChildItem $distribution.FullName -Recurse -File -Include 'LICENSE*','COPYING*','NOTICE*') {
            @('', "$($distribution.BaseName) / $($license.Name)", (Get-Content -Raw -Encoding utf8 $license.FullName)) |
                Add-Content -Encoding utf8 $noticePath
        }
    }

    & $InnoSetup /Qp installer/portmanager.iss
    if ($LASTEXITCODE) { throw 'Inno Setup build failed.' }
}
finally {
    Pop-Location
}
