# Recomputes the sha256 hashes of every inline <script data-k> block in index.html
# and writes them into the Content-Security-Policy meta tag. Run after editing any script.
param([string]$File = (Join-Path $PSScriptRoot '..\index.html'))
$File = (Resolve-Path $File).Path
$html = [IO.File]::ReadAllText($File).Replace("`r`n", "`n")
$sha = [Security.Cryptography.SHA256]::Create()
$hashes = foreach ($m in [regex]::Matches($html, '<script data-k>([\s\S]*?)</script>')) {
  "'sha256-" + [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($m.Groups[1].Value))) + "'"
}
$re = [regex]"script-src [^;]*;"
if (-not $re.IsMatch($html)) { throw 'No script-src found in the CSP meta tag.' }
$cur = $re.Match($html).Value
$keepSelf = if ($cur -match "'self'") { "'self' " } else { '' }
$keepSelf += (([regex]::Matches($cur, 'https://[^\s;]+') | ForEach-Object { $_.Value + ' ' }) -join '')
$html = $re.Replace($html, "script-src $keepSelf$($hashes -join ' ');", 1)
[IO.File]::WriteAllText($File, $html, (New-Object Text.UTF8Encoding($false)))
"Updated CSP with $($hashes.Count) script hashes."
