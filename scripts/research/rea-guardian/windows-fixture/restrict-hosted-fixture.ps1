param([Parameter(Mandatory)][string]$ImagePath)

$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:GITHUB_REPOSITORY -ne 'juniper234/anti-bla' -or $env:GITHUB_REF -ne 'refs/heads/qa/windows-fixed-tree' -or
    $env:GITHUB_EVENT_NAME -ne 'push' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'This preflight requires the dedicated GitHub-hosted QA job.'
}
$expectedTemp = Join-Path $env:RUNNER_TEMP "anti-bla-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
$image = Get-Item -LiteralPath $ImagePath
if ($image.Name -ne 'FixedTree.exe' -or $image.Directory.Parent.FullName -ne $expectedTemp -or
    $image.Directory.Name -notmatch '^fixed-tree-[A-Za-z0-9]+$') {
    throw 'The fixture image is outside the fresh job directory.'
}

$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' }).Count -or
    (Get-Service MpsSvc).Status -ne 'Running') {
    throw 'The runner does not have an active firewall on all profiles.'
}
$name = "AntiBlaFixedTree-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block -Enabled True -Profile Any -Program $image.FullName | Out-Null
$rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name
$filter = $rule | Get-NetFirewallApplicationFilter
if ($rule.Enabled -ne 'True' -or $rule.Action -ne 'Block' -or $rule.Direction -ne 'Outbound' -or
    $rule.Profile -ne 'Any' -or $filter.Program -ne $image.FullName) {
    throw 'The effective outbound rule does not match the fixture image.'
}
Write-Output "Verified outbound block for $($image.FullName), active on all profiles."
# Keep this image-specific rule in place until GitHub disposes of the VM, even on failure.
