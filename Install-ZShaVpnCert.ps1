<#
  Z社 VPN 端末証明書の取り込み（Windows・全端末共通）
  vpn_device_cert.sh win-installer で生成（2026-12-20）。秘密情報は含まない

  使い方:
    1. 利用者が、情シスから共有された Zenkigen-VPN-Device-<コンピューター名>-win.p12 を「ダウンロード」フォルダに保存する
    2. LANSCOPE のファイル配信で .cmd と .ps1 を配り、localsystem 権限で .cmd を実行する
       実行パラメーター: <Distribution File Name> <p12のパスワード>
  処理:
    1. 各ユーザーのダウンロード・デスクトップ・ドキュメント（OneDrive配下を含む）から p12 を探す
    2. p12 の中の端末証明書が「Zenkigen Device <コンピューター名>」で、社内CAが発行したものか確認
    3. 社内CAを「ローカルコンピューター > 信頼されたルート証明機関」に登録
    4. 端末証明書を「ローカルコンピューター > 個人」に登録（秘密鍵はエクスポート不可）
    5. 同じ名前の古い端末証明書を削除し、p12 とこのスクリプトを削除
  ログ: C:\ProgramData\Zenkigen\vpn-cert\install-<日時>.log（パスワードは書かない）
  終了コード: 0=成功（登録済みを含む） 1=失敗 2=p12が見つからない
#>
param([string]$P12Password)
$ErrorActionPreference = 'Stop'
$CaThumbprint = '5281525B1A90258817DD1E3DA8AEBB45A8BE4BFC'
$CnPrefix     = 'Zenkigen Device'

$LogDir = Join-Path $env:ProgramData 'Zenkigen\vpn-cert'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Log = Join-Path $LogDir ('install-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))
function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    Add-Content -Path $Log -Value $line -Encoding UTF8
    Write-Output $line
}
function Get-Cn([string]$Subject) {
    if ($Subject -match '(?:^|,\s*)CN=([^,]+)') { return $Matches[1].Trim() }
    return ''
}

$exitCode = 1
$found = @()
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Computer = $env:COMPUTERNAME
    $ExpectedCn = '{0} {1}' -f $CnPrefix, $Computer
    Write-Log ('開始: 端末 {0} / 実行アカウント {1}' -f $Computer, $id.Name)

    $isAdmin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw ('管理者（SYSTEM）権限で実行してください（実行アカウント: {0}）' -f $id.Name) }
    if ([string]::IsNullOrWhiteSpace($P12Password)) { throw 'パスワードが渡されていません。LANSCOPEの実行パラメーターを確認してください' }
    Write-Log ('パスワード: 受け取りました（{0}文字）' -f $P12Password.Length)

    # 1. p12 を探す
    $pattern = 'Zenkigen-VPN-Device-{0}-win*.p12' -f $Computer
    $profiles = Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') }
    foreach ($p in $profiles) {
        $dirs = @('Downloads', 'Desktop', 'Documents') | ForEach-Object { Join-Path $p.FullName $_ }
        $dirs += Get-ChildItem -Path $p.FullName -Directory -Filter 'OneDrive*' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName; Join-Path $_.FullName 'Desktop'; Join-Path $_.FullName 'Documents' }
        foreach ($d in $dirs) {
            if (Test-Path -LiteralPath $d) {
                $found += Get-ChildItem -LiteralPath $d -Filter $pattern -File -ErrorAction SilentlyContinue
            }
        }
    }
    if ($found.Count -eq 0) {
        $exitCode = 2
        throw ('{0} が見つかりません。利用者に「ダウンロード」フォルダへの保存を依頼してから再配信してください' -f $pattern)
    }
    $file = $found | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    Write-Log ('p12: {0}（{1}件見つかり、最新を使用）' -f $file.FullName, $found.Count)

    # 2. 中身の確認（この時点では登録しない）
    $sec = ConvertTo-SecureString $P12Password -AsPlainText -Force
    try { $pfx = Get-PfxData -FilePath $file.FullName -Password $sec }
    catch { throw 'p12を開けません（パスワード違い、またはファイルが壊れている／OneDriveでオンライン専用になっている）' }
    $dev = $pfx.EndEntityCertificates | Select-Object -First 1
    if (-not $dev) { throw 'p12に端末証明書が入っていません' }
    if ((Get-Cn $dev.Subject) -ne $ExpectedCn) {
        throw ('この端末用の証明書ではありません（証明書: {0} / 期待: {1}）' -f (Get-Cn $dev.Subject), $ExpectedCn)
    }
    if ($dev.NotAfter -lt (Get-Date)) { throw ('証明書の有効期限が切れています（{0:yyyy-MM-dd}）' -f $dev.NotAfter) }
    $ca = @($pfx.OtherCertificates) + @($pfx.EndEntityCertificates) | Where-Object { $_.Thumbprint -eq $CaThumbprint } | Select-Object -First 1
    $caInStore = Test-Path ('Cert:\LocalMachine\Root\' + $CaThumbprint)
    if (-not $ca -and -not $caInStore) { throw '社内CAの証明書が見つかりません（p12の作り方を確認してください）' }
    if ($dev.Issuer -ne ($(if ($ca) { $ca.Subject } else { (Get-Item ('Cert:\LocalMachine\Root\' + $CaThumbprint)).Subject }))) {
        throw ('社内CAが発行した証明書ではありません（発行者: {0}）' -f $dev.Issuer)
    }

    # 3. 社内CA
    if ($caInStore) {
        Write-Log '社内CA: 登録済み'
    } else {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
        $store.Open('ReadWrite'); $store.Add($ca); $store.Close()
        Write-Log ('社内CA: 登録しました（{0}）' -f $ca.Subject)
    }

    # 4. 端末証明書
    $devThumb = $dev.Thumbprint
    if (Test-Path ('Cert:\LocalMachine\My\' + $devThumb)) {
        Write-Log '端末証明書: 登録済み'
    } else {
        Import-PfxCertificate -FilePath $file.FullName -CertStoreLocation 'Cert:\LocalMachine\My' -Password $sec | Out-Null
        Write-Log ('端末証明書: 登録しました（{0} / 期限 {1:yyyy-MM-dd}）' -f $dev.Subject, $dev.NotAfter)
    }
    # p12 に同梱の社内CAが「個人」にも入ることがあるので、あれば取り除く
    if (Test-Path ('Cert:\LocalMachine\My\' + $CaThumbprint)) { Remove-Item ('Cert:\LocalMachine\My\' + $CaThumbprint) -Force }

    $check = Get-Item ('Cert:\LocalMachine\My\' + $devThumb)
    if (-not $check.HasPrivateKey) { throw '端末証明書に秘密鍵がありません' }
    Write-Log '確認: 証明書と秘密鍵がそろっています'

    # 5. 同じ名前の古い端末証明書（再発行前のもの）を削除
    Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.Thumbprint -ne $devThumb -and (Get-Cn $_.Subject) -eq $ExpectedCn -and $_.Issuer -eq $dev.Issuer
    } | ForEach-Object {
        Write-Log ('古い端末証明書を削除しました（期限 {0:yyyy-MM-dd} / {1}）' -f $_.NotAfter, $_.Thumbprint)
        Remove-Item -LiteralPath $_.PSPath -DeleteKey -Force
    }
    $exitCode = 0
}
catch {
    Write-Log ('失敗: {0}' -f $_.Exception.Message)
}
finally {
    if ($exitCode -eq 0) {
        foreach ($f in $found) {
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            Write-Log ('p12を削除しました: {0}' -f $f.FullName)
        }
    }
    Remove-Variable P12Password, sec -ErrorAction SilentlyContinue
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Remove-Item $PSCommandPath -Force -ErrorAction SilentlyContinue
        Write-Log 'スクリプト本体を削除しました'
    }
    Write-Log ('終了: 終了コード {0}' -f $exitCode)
}
exit $exitCode
