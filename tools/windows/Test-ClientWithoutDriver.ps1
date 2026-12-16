#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Client,
    [Parameter(Mandatory)][string]$Winctl,
    [switch]$TestEmergencyRecovery
)
$ErrorActionPreference = 'Stop'
# Installer checks refuse directories that belong to the preparing user. SYSTEM
# has no such directory: its TEMP is trusted, so those checks would fail.
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
    throw 'Запустите от администратора, а не от SYSTEM.'
}
$manifestPath = (Resolve-Path -LiteralPath $Manifest).Path
$base = Split-Path -Parent $manifestPath
$inventory = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
if ($inventory.schema -cne 'aegis_windows_test_binaries_v1' -or
    $inventory.source_commit -cnotmatch '^[a-f0-9]{40}$') {
    throw 'Некорректная опись тестовых программ.'
}
if (Test-Path -LiteralPath $Output) { throw 'Для попытки нужен новый каталог.' }
$null = New-Item -ItemType Directory -Path $Output
$env:AEGIS_TEST_CLIENT = (Resolve-Path -LiteralPath $Client).Path
$env:AEGIS_SCM_TEST_CLIENT = $env:AEGIS_TEST_CLIENT
$env:AEGIS_TEST_WINCTL = (Resolve-Path -LiteralPath $Winctl).Path
$programs = @{}
foreach ($entry in $inventory.tests) {
    if ($entry.file -cnotmatch '^[a-zA-Z0-9_-]+\.exe$' -or
        $entry.sha256 -cnotmatch '^[a-f0-9]{64}$' -or $programs.ContainsKey($entry.id)) {
        throw 'Некорректный файл или повтор в описи.'
    }
    $path = Join-Path $base $entry.file
    $item = Get-Item -Force -LiteralPath $path
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256) {
        throw 'Контрольная сумма тестовой программы не совпала.'
    }
    $programs.Add($entry.id, $path)
}
$script:failed = $false
# Windows PowerShell 5.1 turns redirected stderr of a program into a terminating
# error, so the output goes straight to files.
function Invoke-Program([string]$Exe, [string[]]$Arguments, [string]$LogPath) {
    $process = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $LogPath -RedirectStandardError "$LogPath.stderr"
    $process.ExitCode
}
function Invoke-Case([string]$Name, [string]$Id, [string[]]$TestArguments) {
    if (-not $programs.ContainsKey($Id)) { throw "Нет тестовой программы: $Id" }
    $exe = $programs[$Id]
    $listing = Join-Path $Output "$Name.list.txt"
    $code = Invoke-Program $exe ($TestArguments + '--list') $listing
    if ($code -ne 0 -or -not ((Get-Content -LiteralPath $listing) -match ': test$')) {
        throw "Пустая или недоступная выборка: $Name"
    }
    $begin = [DateTime]::UtcNow.ToString('o')
    $code = Invoke-Program $exe ($TestArguments + '--test-threads=1', '--nocapture') (Join-Path $Output "$Name.log")
    if ($code -ne 0) { $script:failed = $true }
    [pscustomobject]@{ case = $Name; begin_utc = $begin; end_utc = [DateTime]::UtcNow.ToString('o')
        exit_code = $code; source_commit = $inventory.source_commit; driver_required = $false } |
        ConvertTo-Json -Compress | Add-Content -Encoding UTF8 -LiteralPath (Join-Path $Output 'results.jsonl')
}
Invoke-Case 'wfp-and-routes' 'lib:aegis_core' @('windows_tunnel::', '--include-ignored', '--skip', 'signed_adapter_routes_and_cleanup')
Invoke-Case 'ip-tunnel-user-mode' 'bin:aegis-client' @('ingress::wide::ip_tunnel::', '--include-ignored', '--skip', 'real_windows_sockets_dns_tcp_udp_through_aegis_tun', '--skip', 'native_tunnel_survives_relay_outages_and_repeated_flows', '--skip', 'current_host_full_tunnel')
Invoke-Case 'install-without-driver' 'bin:aegis-winctl' @('install::', '--ignored', '--skip', 'checkpoint_cross_account', '--skip', 'full_package_service_crash_upgrade_and_rollback')
Invoke-Case 'scm' 'bin:aegis-winctl' @('service::tests::native_scm_start_stop_restart_and_failed_initialization', '--exact', '--ignored')
# A service that fails and is restarted by SCM: disconnect and uninstall must
# stay in force at every point of that loop.
Invoke-Case 'scm-restart-loop' 'bin:aegis-winctl' @('service::halt_native_tests::native_', '--ignored')
if ($TestEmergencyRecovery) {
    # Disposable guest only. Refuses existing AegisClient or product filters.
    # The test scopes runtime blocking to its own EXE and does not reboot.
    Invoke-Case 'emergency-recovery' 'bin:aegis-winctl' @('tunnel::tests::emergency_command_removes_boot_filters_without_installed_files', '--exact', '--ignored')
}
# Features that the source does not offer on Windows, and one test that reads
# the repository. Everything else in the two libraries must pass.
$notOffered = @(
    # Research export needs Unix 0600 files and refuses to open here.
    'endpoint_learner::tests::abandoned_export_closes_only_last_clone_without_reward',
    'endpoint_learner::tests::research_export_preserves_real_learner_decisions_and_qualified_outcomes',
    'routing_export::native_wire_tests::fixed_entropy_native_tls_h2_export_preserves_bytes_and_schedule',
    'routing_export::tests::attempt_scope_boxes_large_inputs_before_their_first_poll',
    'routing_export::tests::concurrent_last_owner_drop_records_once_and_settled_drop_is_inert',
    'routing_export::tests::contended_abandonment_keeps_client_alive_without_deadlocking_or_reward',
    'routing_export::tests::scoped_real_socket_keeps_numeric_dial_and_cancellation_population',
    # The event log is bounded but never rotated without a portable inode.
    'sink_policy_tests::constructor_during_owner_rotation_cannot_create_the_active_name',
    'sink_policy_tests::oversized_earlier_log_keeps_only_its_newest_whole_records_within_the_bound',
    'sink_policy_tests::oversized_earlier_log_with_a_torn_tail_keeps_only_whole_records',
    'sink_policy_tests::own_recorded_predecessor_is_replaced_after_an_owner_restart',
    'sink_policy_tests::second_writer_on_the_same_path_writes_nothing_while_the_first_owns_it',
    'sink_policy_tests::sustained_events_stay_within_two_bounded_files_and_keep_the_newest',
    'sink_policy_tests::torn_record_ending_exactly_at_the_bound_keeps_only_whole_records',
    'sink_policy_tests::torn_tail_longer_than_a_file_does_not_displace_earlier_whole_records',
    # A Linux-only product mode with Linux paths.
    'device_bundle_profile::sfu_profile_capability_tests::signed_sfu_bundle_is_inert_until_explicit_provider_capability'
) | ForEach-Object { '--skip', $_ }
$needsSourceTree = @('--skip', 'liu_channel::tests::cross_platform_evidence_gate_requires_all_platforms')
$notForClient = @(
    # Read the source tree.
    'device_identity::gateway_writer_entry_tests::f32_live_authority_owns_a_periodic_non_enabled_identity_timer',
    'relay::carrier_loop_tests::carrier_tcp_dials_disable_nagle',
    # Research export needs Unix 0600 files.
    'export_custody_tests::native_export_corresponds_to_independent_listener_restart_and_deadline'
) | ForEach-Object { '--skip', $_ }
# Ordinary tests keep ignored driver/machine-wide scenarios excluded.
Invoke-Case 'control' 'bin:aegis-winctl' @()
Invoke-Case 'core' 'lib:aegis_core' $needsSourceTree
Invoke-Case 'client-library' 'lib:aegis_client' $notOffered
Invoke-Case 'client' 'bin:aegis-client' $notForClient
if ($script:failed) { throw 'Есть упавшие проверки; см. results.jsonl и отдельные журналы.' }
