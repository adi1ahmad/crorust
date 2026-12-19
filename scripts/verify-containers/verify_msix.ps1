param(
    [Parameter(Mandatory = $true)]
    [string]$MsixPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $MsixPath)) {
    throw "MSIX package not found: $MsixPath"
}

$kitRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
$sdkBin = Get-ChildItem -Path $kitRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^10\.' } |
    Sort-Object {
        try { [version]$_.Name } catch { [version]"0.0.0.0" }
    } -Descending |
    ForEach-Object { Join-Path $_.FullName "x64" } |
    Where-Object { (Test-Path (Join-Path $_ "MakeAppx.exe")) -and (Test-Path (Join-Path $_ "MakePri.exe")) } |
    Select-Object -First 1

if (-not $sdkBin) {
    throw "Could not locate Windows SDK MakeAppx.exe and MakePri.exe under $kitRoot"
}

$makeAppx = Join-Path $sdkBin "MakeAppx.exe"
$makePri = Join-Path $sdkBin "MakePri.exe"

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("crorust-msix-verify-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $unpackDir = Join-Path $tempDir "unpacked"
    Write-Host "==> Verifying MSIX structure via MakeAppx unpack: $MsixPath"
    & $makeAppx unpack /p $MsixPath /d $unpackDir /o
    if ($LASTEXITCODE -ne 0) {
        throw "MakeAppx unpack failed with exit code $LASTEXITCODE"
    }

    # Verify XML root elements and default namespaces directly inside the ZIP container
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $MsixPath).Path)
    try {
        $ctEntry = $zip.GetEntry("[Content_Types].xml")
        if (-not $ctEntry) { throw "Missing [Content_Types].xml in MSIX" }
        $ctReader = New-Object System.IO.StreamReader($ctEntry.Open())
        [xml]$ctXml = $ctReader.ReadToEnd()
        $ctReader.Close()
        if ($ctXml.DocumentElement.LocalName -ne "Types" -or
            $ctXml.DocumentElement.NamespaceURI -ne "http://schemas.openxmlformats.org/package/2006/content-types") {
            throw "Invalid [Content_Types].xml root element or namespace"
        }

        $bmEntry = $zip.GetEntry("AppxBlockMap.xml")
        if (-not $bmEntry) { throw "Missing AppxBlockMap.xml in MSIX" }
        $bmReader = New-Object System.IO.StreamReader($bmEntry.Open())
        [xml]$bmXml = $bmReader.ReadToEnd()
        $bmReader.Close()
        if ($bmXml.DocumentElement.LocalName -ne "BlockMap" -or
            $bmXml.DocumentElement.NamespaceURI -ne "http://schemas.microsoft.com/appx/2010/blockmap") {
            throw "Invalid AppxBlockMap.xml root element or namespace"
        }
        $bmFiles = @($bmXml.DocumentElement.File)
        if ($bmFiles.Count -eq 0) {
            throw "Spec violation: AppxBlockMap.xml contains zero <File> entries"
        }
        foreach ($f in $bmFiles) {
            if ($f.Name -eq "[Content_Types].xml") {
                throw "Spec violation: [Content_Types].xml must NOT appear in AppxBlockMap.xml"
            }
            if (-not $f.LfhSize) {
                throw "Spec violation: AppxBlockMap <File> missing mandatory @LfhSize for $($f.Name)"
            }
        }
    } finally {
        $zip.Dispose()
    }

    # Verify resources.pri via Microsoft's MakePri dump
    $priPath = Join-Path $unpackDir "resources.pri"
    if (Test-Path $priPath) {
        $priXmlOut = Join-Path $tempDir "pri_dump.xml"
        Write-Host "==> Verifying MRM PRI v2 table via MakePri dump: $priPath"
        & $makePri dump /if $priPath /of $priXmlOut /o
        if ($LASTEXITCODE -ne 0) {
            throw "MakePri dump failed with exit code $LASTEXITCODE"
        }
    }

    # Verify Authenticode signature structure
    Write-Host "==> Verifying Authenticode signature: $MsixPath"
    $sig = Get-AuthenticodeSignature -FilePath $MsixPath
    if (-not $sig.SignerCertificate) {
        throw "MSIX is missing a SignerCertificate (Status=$($sig.Status))"
    }
    $allowed = @("Valid", "UnknownError") # UnknownError is expected for untrusted self-signed debug certs
    if ($allowed -notcontains $sig.Status.ToString()) {
        throw "Unexpected Authenticode signature status: $($sig.Status) ($($sig.StatusMessage))"
    }

    Write-Host "PASS: MSIX verified ($MsixPath, Status=$($sig.Status))"
} finally {
    Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
