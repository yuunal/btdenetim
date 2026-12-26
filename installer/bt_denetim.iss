; BT Denetim - Inno Setup kurulum betigi. Derleme: iscc /DSurum=1.0.0 installer\bt_denetim.iss
#ifndef Surum
  #define Surum "0.0.0"
#endif
#define Ad "BT Denetim"

[Setup]
AppId={{6F0B7D3E-5C1A-4E55-9B1D-7A2F3C9D8E41}
AppName={#Ad}
AppVersion={#Surum}
AppPublisher=BT Denetim
DefaultDirName={autopf}\{#Ad}
DefaultGroupName={#Ad}
DisableProgramGroupPage=yes
OutputDir=..\cikti
OutputBaseFilename=BT-Denetim-Kurulum-{#Surum}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
SetupIconFile=..\logo\bt.ico
UninstallDisplayIcon={app}\bt_denetim.exe
UninstallDisplayName={#Ad}
CloseApplications=no
RestartApplications=no

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"

[Dirs]
Name: "{commonappdata}\{#Ad}"; Permissions: admins-full system-full

[Files]
Source: "..\dist\bt_denetim\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion createallsubdirs
Source: "kur_gorev.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
Root: HKLM; Subkey: "Software\BTDenetim"; ValueType: string; ValueName: "Port"; ValueData: "{code:SecPort}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\BTDenetim"; ValueType: string; ValueName: "Https"; ValueData: "{code:HttpsDeger}"
Root: HKLM; Subkey: "Software\BTDenetim"; ValueType: string; ValueName: "YedekKopya"; ValueData: "{code:SecYedek}"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\kur_gorev.ps1"" -Port {code:SecPort} -Dizin ""{app}"" -Veri ""{commonappdata}\{#Ad}"" {code:HttpsBayrak} {code:YedekBayrak}"; Flags: runhidden waituntilterminated; StatusMsg: "Servis kuruluyor ve başlatılıyor..."
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""BT Denetim Guncelleme"" /F"; Flags: runhidden; StatusMsg: "Geçici görev temizleniyor..."
Filename: "{code:PanelUrl}"; Description: "Paneli tarayıcıda aç"; Flags: postinstall shellexec skipifsilent nowait

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\kur_gorev.ps1"" -Kaldir"; Flags: runhidden waituntilterminated; RunOnceId: "GorevKaldir"

[Code]
var
  AyarSayfa: TInputQueryWizardPage;
  HttpsSayfa: TInputOptionWizardPage;
  DbSayfa: TInputFileWizardPage;
  TasinacakDb: String;

function Kayitli(Ad, Varsayilan: String): String;
var D: String;
begin
  if RegQueryStringValue(HKLM, 'Software\BTDenetim', Ad, D) then Result := D else Result := Varsayilan;
end;

procedure InitializeWizard;
begin
  AyarSayfa := CreateInputQueryPage(wpSelectDir, 'Servis ayarları', 'Panel hangi portta çalışsın?', 'Panel ag üzerindeki bilgisayarlardan http://SUNUCU:PORT adresiyle açılır. Güvenlik duvarı kuralı otomatik eklenir.');
  AyarSayfa.Add('Port (varsayılan 8081):', False);
  AyarSayfa.Add('Yedek kopya klasörü (isteğe bağlı, örnek: \\sunucu\paylasim\btyedek):', False);
  AyarSayfa.Values[0] := Kayitli('Port', '8081');
  AyarSayfa.Values[1] := Kayitli('YedekKopya', '');
  HttpsSayfa := CreateInputOptionPage(AyarSayfa.ID, 'Güvenli bağlantı', 'HTTPS kullanılsın mi?', 'HTTPS seçilirse kendinden imzalı bir sertifika üretilir; tarayıcılar ilk girişte uyarı verir.', False, False);
  HttpsSayfa.Add('HTTPS kullan');
  HttpsSayfa.Values[0] := (Kayitli('Https', '0') = '1');
  DbSayfa := CreateInputFilePage(HttpsSayfa.ID, 'Eski sürümden geçiş', 'Daha önce Python betiğiyle çalıştırdınız mı?', 'Varsa eski bt_denetim_v4.db dosyasını seçin; yeni kuruluma taşınır. Boş bırakılabilir. Yeni kurulumda veritabanı zaten varsa hangisinin kullanılacağı sorulur.');
  DbSayfa.Add('Veritabanı dosyası:', 'Veritabanı|*.db|Tüm dosyalar|*.*', '.db');
  { Sessiz kurulumda tasima icin: /ESKIDB="C:\yol\bt_denetim_v4.db" }
  DbSayfa.Values[0] := ExpandConstant('{param:ESKIDB|}');
end;

function HedefDb: String;
begin
  Result := ExpandConstant('{commonappdata}\{#Ad}\bt_denetim_v4.db');
end;

function DbSecimiTamam: Boolean;
var Kaynak: String;
begin
  Result := True; TasinacakDb := ''; Kaynak := Trim(DbSayfa.Values[0]);
  if Kaynak = '' then exit;
  if not FileExists(Kaynak) then begin
    SuppressibleMsgBox('Dosya bulunamadı: ' + Kaynak + #13#10 + 'Klasörü değil, bt_denetim_v4.db dosyasının kendisini seçin.', mbError, MB_OK, IDOK);
    Result := False; exit;
  end;
  if CompareText(ExpandFileName(Kaynak), HedefDb) = 0 then exit;
  if FileExists(HedefDb) and not WizardSilent then
    case MsgBox('Bu bilgisayarda panelin zaten bir veritabanı var.' + #13#10#13#10 + 'Evet: Seçtiğiniz dosya kullanılır, şimdiki veritabanı yedeklenir.' + #13#10 + 'Hayır: Şimdiki veritabanı kalır, seçtiğiniz dosya taşınmaz.' + #13#10#13#10 + 'Seçtiğiniz dosya kullanılsın mı?', mbConfirmation, MB_YESNOCANCEL) of
      IDNO: exit;
      IDCANCEL: begin Result := False; exit; end;
    end;
  TasinacakDb := Kaynak;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var P: Integer;
begin
  Result := True;
  if CurPageID = AyarSayfa.ID then begin
    P := StrToIntDef(Trim(AyarSayfa.Values[0]), 0);
    if (P < 1) or (P > 65535) then begin MsgBox('Geçerli bir port girin (1-65535).', mbError, MB_OK); Result := False; end;
  end;
  if CurPageID = DbSayfa.ID then Result := DbSecimiTamam;
end;

function SecPort(Param: String): String; begin Result := IntToStr(StrToIntDef(Trim(AyarSayfa.Values[0]), 8081)); end;
function SecYedek(Param: String): String; begin Result := Trim(AyarSayfa.Values[1]); end;
function HttpsDeger(Param: String): String; begin if HttpsSayfa.Values[0] then Result := '1' else Result := '0'; end;
function HttpsBayrak(Param: String): String; begin if HttpsSayfa.Values[0] then Result := '-Https' else Result := ''; end;
function YedekBayrak(Param: String): String;
begin
  if Trim(AyarSayfa.Values[1]) <> '' then Result := '-YedekKopya "' + Trim(AyarSayfa.Values[1]) + '"' else Result := '';
end;
function PanelUrl(Param: String): String;
begin
  if HttpsSayfa.Values[0] then Result := 'https://localhost:' + SecPort('') else Result := 'http://localhost:' + SecPort('');
end;

procedure DurdurEskiServis;
var K: Integer;
begin
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "BT Denetim Paneli"', '', SW_HIDE, ewWaitUntilTerminated, K);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM bt_denetim.exe', '', SW_HIDE, ewWaitUntilTerminated, K);
  Sleep(1500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  DurdurEskiServis;
  Result := '';
end;

procedure VeritabaniTasi;
var Hedef, Yedek: String; Vardi: Boolean;
begin
  Hedef := HedefDb; Vardi := FileExists(Hedef);
  Yedek := Hedef + '.tasima-oncesi-' + GetDateTimeString('yyyymmdd_hhnnss', #0, #0);
  ForceDirectories(ExtractFileDir(Hedef));
  if Vardi and not RenameFile(Hedef, Yedek) then
    RaiseException('Şimdiki veritabanı yedeklenemedi, taşıma yapılmadı. Panel kapalı olmalı.');
  { Yarim kalmis islem gunlugu yanlis veritabanina uygulanmasin }
  if FileExists(Hedef + '-journal') then RenameFile(Hedef + '-journal', Yedek + '-journal');
  if not FileCopy(TasinacakDb, Hedef, True) then begin
    if Vardi then begin
      RenameFile(Yedek, Hedef);
      if FileExists(Yedek + '-journal') then RenameFile(Yedek + '-journal', Hedef + '-journal');
    end;
    RaiseException('Eski veritabanı kopyalanamadı: ' + TasinacakDb);
  end;
  if FileExists(TasinacakDb + '-journal') then FileCopy(TasinacakDb + '-journal', Hedef + '-journal', False);
  Log('Veritabani tasindi: ' + TasinacakDb);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssInstall) and (TasinacakDb <> '') then VeritabaniTasi;
end;
