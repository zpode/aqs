// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace AqsConsole;

internal sealed class MainForm : Form
{
    private const int MaxInputLength = 1_000_000;
    private const int MinPassphraseLength = 12;
    // An encrypted value is several times longer than its plaintext, so the input box allows more.
    private const int MaxTokenLength = 6_000_000;

    private readonly ComboBox _profile = new() { Name = "profile", DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
    private readonly RadioButton _encrypt = new() { Name = "encrypt", Text = "&Encrypt", Checked = true, AutoSize = true };
    private readonly RadioButton _decrypt = new() { Name = "decrypt", Text = "&Decrypt", AutoSize = true };
    private readonly TextBox _input = MultilineBox("input", readOnly: false);
    private readonly TextBox _passphrase = new() { Name = "passphrase", UseSystemPasswordChar = true, Dock = DockStyle.Fill };
    private readonly CheckBox _show = new() { Text = "&Show", AutoSize = true };
    private readonly Button _generate = new() { Name = "generate", Text = "Ge&nerate", AutoSize = true };
    private readonly Button _go = new() { Name = "go", Text = "&GO", Width = 120, Height = 36 };
    private readonly Button _clear = new() { Text = "C&lear", Width = 90, Height = 36 };
    private readonly TextBox _output = MultilineBox("output", readOnly: true);
    private readonly Button _copy = new() { Name = "copy", Text = "&Copy output", AutoSize = true, Enabled = false };
    private readonly Button _reuse = new() { Name = "reuse", Text = "Use output as &input", AutoSize = true, Enabled = false };
    private readonly ToolStripStatusLabel _status = new() { Name = "status", Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    private readonly ToolStripProgressBar _progress = new() { Style = ProgressBarStyle.Marquee, Visible = false };
    private readonly ErrorProvider _errors = new() { BlinkStyle = ErrorBlinkStyle.NeverBlink };
    private readonly TableLayoutPanel _layout = new() { Dock = DockStyle.Fill, ColumnCount = 1, Padding = new Padding(12, 8, 24, 8) };
    private readonly Label _profileLabel = Label("AQS &profile:");
    private int _encryptProfile = AqsCrypto.DefaultProfile; // the user's choice, restored after decrypting
    private readonly ComboBox _useCase = new() { Name = "useCase", DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Top };
    private readonly Label _advice = new() { Name = "advice", AutoSize = true, Margin = new Padding(3, 6, 3, 3) };
    private readonly Button _useAdvice = new() { Name = "useAdvice", AutoSize = true };
    private readonly TextBox _details = new()
    {
        Name = "details", Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        Dock = DockStyle.Fill, BackColor = SystemColors.Window,
    };
    // The list holds the local methods (in KeyMethod order), then cloud providers, then JWT.
    private const int LocalSources = 6;
    private const int PassphraseSource = 0;
    private readonly ComboBox _source = new() { Name = "source", DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
    private readonly Label _keyLabel = Label("");
    private readonly TextBox _kmsKey = new()
    {
        Name = "kmsKey", Dock = DockStyle.Fill, Visible = false,
    };
    private readonly IKeyWrapper[] _wrappers;
    private readonly Dictionary<string, string> _keyNames;
    private IKeyWrapper? _shownProvider;
    private bool _busy;

    private enum JwtSource { None, Hs512, MlDsa }
    private const string HsName = "JWT: HS512 (passphrase)", MlDsaName = "JWT: ML-DSA-87 (quantum safe)";
    private readonly Label _inputLabel = Label("Input &value:");
    private readonly CheckBox _jwtEncrypt = new() { Name = "jwtEncrypt", Text = "Encrypt the &token", Checked = true, AutoSize = true };
    private readonly Label _lifetimeLabel = Label("Lifetime (min):");
    private readonly NumericUpDown _lifetime = new() { Name = "lifetime", Minimum = 1, Maximum = 525_600, Value = 60, Width = 80 };
    private readonly Button _sample = new() { Name = "sample", Text = "Sample c&laims", AutoSize = true };
    private readonly Button _publicKey = new() { Name = "publicKey", Text = "Copy my pu&blic key", AutoSize = true };
    private readonly Label _trustedLabel = Label("Trusted issuer's public key (PEM). Empty means this PC's key:");
    private readonly TextBox _trustedKey = new()
    {
        Name = "trustedKey", Multiline = true, Height = 56, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical,
        MaxLength = 10_000, Font = new Font("Consolas", 9f),
    };
    private Control _jwtRow = null!;
    private const string KeyFileSetting = "Key file";
    private readonly Label _keyFileLabel = Label("Key &file:");
    private readonly TextBox _keyFile = new() { Name = "keyFile", Dock = DockStyle.Fill };
    private readonly Button _browseKey = new() { Name = "browseKey", Text = "Bro&wse...", AutoSize = true };
    private readonly Button _newKey = new() { Name = "newKey", Text = "&New key file...", AutoSize = true };
    private readonly Label _recipientLabel = Label("Recipient's ML-KEM-1024 public key (PEM). Empty means this PC's key:");
    private readonly TextBox _recipient = new()
    {
        Name = "recipient", Multiline = true, Height = 56, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical,
        MaxLength = 10_000, Font = new Font("Consolas", 9f),
    };
    private readonly Button _myKemKey = new() { Name = "myKemKey", Text = "Copy my pu&blic key", AutoSize = true };
    private Control _keyFileRow = null!;

    /// <summary>Shows a warning and returns the button chosen. Replaceable so it can be tested.</summary>
    internal Func<IWin32Window, TaskDialogPage, TaskDialogButton> ShowWarning = (owner, page) => TaskDialog.ShowDialog(owner, page);

    public MainForm() : this(KeyWrappers.All()) { }

    internal MainForm(IKeyWrapper[] wrappers)
    {
        _wrappers = wrappers;
        foreach (KeyMethod method in Enum.GetValues<KeyMethod>()) _source.Items.Add(KeyMethods.Name(method));
        foreach (var wrapper in wrappers) _source.Items.Add(wrapper.DisplayName);
        _source.Items.AddRange([HsName, MlDsaName]);
        _source.Width = 260;
        _source.SelectedIndex = PassphraseSource; // a cloud service is used only when the user picks it
        _keyNames = Settings.LoadKeyNames();
        Text = "AQS Console";
        Font = new Font("Segoe UI", 10f);
        AutoScaleDimensions = new SizeF(96f, 96f);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1140, 700);
        MinimumSize = new Size(960, 690);
        StartPosition = FormStartPosition.CenterScreen;

        foreach (int n in AqsCrypto.Profiles) _profile.Items.Add($"AQS-CS-{n}");
        _profile.SelectedIndex = Array.IndexOf(AqsCrypto.Profiles, AqsCrypto.DefaultProfile);

        AddRow(Row(_profileLabel, _profile, _encrypt, _decrypt));
        AddRow(_inputLabel);
        AddRow(_input, 50);
        AddRow(Row(Label("&Key source:"), _source));
        AddRow(_keyLabel);
        var passphraseRow = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 3, Margin = Padding.Empty };
        passphraseRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        passphraseRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        passphraseRow.Controls.Add(_passphrase, 0, 0);
        passphraseRow.Controls.Add(_show, 1, 0);
        passphraseRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        passphraseRow.Controls.Add(_generate, 2, 0);
        AddRow(passphraseRow);
        AddRow(_kmsKey);
        AddRow(_recipientLabel);
        AddRow(_recipient);
        AddRow(Row(_myKemKey));
        AddRow(_keyFileLabel);
        var keyFileRow = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 3, Margin = Padding.Empty };
        keyFileRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        keyFileRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        keyFileRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        keyFileRow.Controls.Add(_keyFile, 0, 0);
        keyFileRow.Controls.Add(_browseKey, 1, 0);
        keyFileRow.Controls.Add(_newKey, 2, 0);
        _keyFileRow = keyFileRow;
        AddRow(keyFileRow);
        _keyFile.Text = _keyNames.GetValueOrDefault(KeyFileSetting, "");
        _jwtRow = Row(_jwtEncrypt, _lifetimeLabel, _lifetime, _sample, _publicKey);
        AddRow(_jwtRow);
        AddRow(_trustedLabel);
        AddRow(_trustedKey);
        AddRow(Row(_go, _clear));
        AddRow(Label("&Output (read-only):"));
        AddRow(_output, 50);
        AddRow(Row(_copy, _reuse));
        AddRow(new Label
        {
            Text = "Research cipher, not independently reviewed. Do not use it to protect real data.",
            AutoSize = true,
            ForeColor = Color.Firebrick,
        });

        var statusStrip = new StatusStrip();
        statusStrip.Items.AddRange([_status, _progress]);
        Controls.Add(_layout);
        Controls.Add(BuildGuide());
        Controls.Add(statusStrip);
        AcceptButton = _go;

        _go.Click += async (_, _) => await RunAsync();
        _generate.Click += (_, _) => GeneratePassphrase();
        _clear.Click += (_, _) => ClearAll();
        _copy.Click += (_, _) => CopyOutput();
        _reuse.Click += (_, _) => ReuseOutput();
        _show.CheckedChanged += (_, _) => _passphrase.UseSystemPasswordChar = !_show.Checked;
        // Any change to the request makes the previous output stale.
        _input.MaxLength = MaxTokenLength;
        _input.TextChanged += (_, _) => { OnRequestChanged(); DetectToken(); };
        _passphrase.TextChanged += (_, _) => OnRequestChanged();
        _profile.SelectedIndexChanged += (_, _) =>
        {
            if (_encrypt.Checked) _encryptProfile = SelectedProfile;
            OnRequestChanged();
        };
        _encrypt.CheckedChanged += (_, _) => OnModeChanged();
        _profile.SelectedIndexChanged += (_, _) => RefreshGuide();
        _passphrase.TextChanged += (_, _) => RefreshGuide();
        _useCase.SelectedIndexChanged += (_, _) => RefreshGuide();
        _useAdvice.Click += (_, _) =>
        {
            int profile = ProfileInfo.UseCases[_useCase.SelectedIndex].Profile;
            SelectProfile(profile);
            SetStatus($"AQS-CS-{profile} selected. Press GO to encrypt.", Color.Black);
        };
        FormClosing += (_, e) => e.Cancel = _busy && e.CloseReason == CloseReason.UserClosing;

        _source.SelectedIndexChanged += (_, _) => OnSourceChanged();
        _kmsKey.TextChanged += (_, _) => OnRequestChanged();
        _passphraseRow = passphraseRow;
        _jwtEncrypt.CheckedChanged += (_, _) => { OnRequestChanged(); UpdateLayoutForSource(); RefreshGuide(); };
        _lifetime.ValueChanged += (_, _) => OnRequestChanged();
        _trustedKey.TextChanged += (_, _) => OnRequestChanged();
        _sample.Click += (_, _) => InsertSampleClaims();
        _keyFile.TextChanged += (_, _) => OnRequestChanged();
        _recipient.TextChanged += (_, _) => OnRequestChanged();
        _browseKey.Click += (_, _) => BrowseKeyFile();
        _newKey.Click += (_, _) => NewKeyFile();
        _myKemKey.Click += (_, _) => CopyKemKey();
        _publicKey.Click += (_, _) => CopyPublicKey();
        SetStatus("Ready. Enter a value and a passphrase, then press GO.", Color.Black);
        OnSourceChanged();
    }

    private readonly Control _passphraseRow;

    private IKeyWrapper? Provider =>
        _source.SelectedIndex >= LocalSources && _source.SelectedIndex < LocalSources + _wrappers.Length
            ? _wrappers[_source.SelectedIndex - LocalSources] : null;

    private KeyMethod? Method => _source.SelectedIndex < LocalSources ? (KeyMethod)_source.SelectedIndex : null;

    private JwtSource JwtMode => (_source.SelectedIndex - LocalSources - _wrappers.Length + 1) switch
    {
        1 => JwtSource.Hs512,
        2 => JwtSource.MlDsa,
        _ => JwtSource.None,
    };

    private bool UsingKms => Provider is not null;

    private void OnSourceChanged()
    {
        OnRequestChanged();
        // Each provider keeps its own key name in the box.
        if (_shownProvider is not null) _keyNames[_shownProvider.DisplayName] = _kmsKey.Text;
        _shownProvider = Provider;
        if (Provider is { } provider)
        {
            _kmsKey.PlaceholderText = provider.KeyNameFormat;
            _kmsKey.Text = _keyNames.GetValueOrDefault(provider.DisplayName, "");
        }
        UpdateLayoutForSource();
        RefreshGuide();
        // Refresh the hint for a pasted value, but leave a manual choice of Encrypt alone.
        if (_decrypt.Checked) DetectToken();
    }

    private void UpdateLayoutForSource()
    {
        JwtSource jwt = JwtMode;
        bool creating = _encrypt.Checked;
        bool mlDsa = jwt == JwtSource.MlDsa;

        _encrypt.Text = jwt == JwtSource.None ? "&Encrypt" : "&Create";
        _decrypt.Text = jwt == JwtSource.None ? "&Decrypt" : "&Open && verify";
        _inputLabel.Text = jwt == JwtSource.None ? "Input &value:" : creating ? "Claims (JSON) &value:" : "Token &value:";
        _keyLabel.Text = UsingKms ? "Cloud key &name:"
            : mlDsa ? "Pass&phrase (only for encrypted tokens):"
            : "Pass&phrase (the same one is needed to decrypt):";
        bool passphrase = jwt != JwtSource.None || (Method is { } m && KeyMethods.UsesPassphrase(m));
        _passphraseRow.Visible = passphrase;
        _keyLabel.Visible = passphrase || UsingKms;
        _kmsKey.Visible = UsingKms;
        _generate.Visible = creating; // a new passphrase cannot open an existing value
        _keyFileLabel.Visible = _keyFileRow.Visible = Method is { } f && KeyMethods.UsesKeyFile(f);
        bool mlKem = Method == KeyMethod.MlKem;
        _recipientLabel.Visible = _recipient.Visible = mlKem && creating;
        _myKemKey.Parent!.Visible = mlKem;

        _jwtRow.Visible = jwt != JwtSource.None;
        _jwtEncrypt.Visible = _lifetimeLabel.Visible = _lifetime.Visible = _sample.Visible = creating;
        _publicKey.Visible = mlDsa;
        _jwtRow.Visible &= creating || mlDsa;
        _trustedLabel.Visible = _trustedKey.Visible = mlDsa && !creating;

        // The value decides the profile when opening; an unencrypted JWT has none.
        _profile.Enabled = creating && (jwt == JwtSource.None || _jwtEncrypt.Checked);
        _profileLabel.Text = creating ? "AQS &profile:" : "AQS profile (auto):";
    }

    private int SelectedProfile => AqsCrypto.Profiles[_profile.SelectedIndex];

    private async Task RunAsync()
    {
        if (_busy || !ValidateRequest()) return;
        if (_encrypt.Checked && !ConfirmQuantumSafety()) return;

        bool encrypting = _encrypt.Checked;
        int profile = SelectedProfile;
        string input = _input.Text;
        string passphrase = _passphrase.Text;
        if (JwtMode != JwtSource.None)
        {
            await RunJwtAsync();
            return;
        }

        if (Method is { } local && local != KeyMethod.Pbkdf2)
        {
            await RunLocalAsync(local);
            return;
        }

        IKeyWrapper? provider = Provider;
        bool kms = provider is not null;
        string keyName = _kmsKey.Text.Trim();

        SetBusy(true);
        SetStatus($"{(encrypting ? "Encrypting" : "Decrypting")} with AQS-CS-{profile}...", Color.Black);
        try
        {
            var timer = Stopwatch.StartNew();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            string result = await Task.Run(async () => (kms, encrypting) switch
            {
                (false, true) => AqsCrypto.Encrypt(profile, input, passphrase),
                (false, false) => AqsCrypto.Decrypt(profile, input, passphrase),
                (true, true) => await AqsCrypto.EncryptWithKmsAsync(profile, input, keyName, provider!, timeout.Token),
                (true, false) => await AqsCrypto.DecryptWithKmsAsync(profile, input, keyName, provider!, timeout.Token),
            });
            if (provider is not null) Settings.SaveKeyName(provider.DisplayName, keyName);
            _output.Text = result;
            _copy.Enabled = _reuse.Enabled = result.Length > 0;
            SetStatus($"{(encrypting ? "Encrypted" : "Decrypted")} successfully with AQS-CS-{profile} " +
                      $"{(provider is null ? "" : $"and {provider.DisplayName} ")}in {timer.ElapsedMilliseconds} ms.", Color.DarkGreen);
        }
        catch (CryptographicException)
        {
            Fail(kms
                ? "Decryption failed: the value was changed or cut off."
                : "Decryption failed: the passphrase is wrong, or the value was changed or cut off.");
        }
        catch (Exception ex)
        {
            Fail(ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    /// <summary>
    /// Before creating a value, warns if it would not be quantum safe and asks whether to change or continue.
    /// Never asked when opening a value: its protection is already fixed.
    /// </summary>
    private bool ConfirmQuantumSafety()
    {
        // With a key file as well, the file alone supplies 256 bits, so the passphrase is not checked.
        bool passphraseIsTheKey = Method is KeyMethod.Pbkdf2 or KeyMethod.Argon2id or KeyMethod.Scrypt
                                  || JwtMode == JwtSource.Hs512
                                  || (JwtMode == JwtSource.MlDsa && _jwtEncrypt.Checked);
        if (passphraseIsTheKey)
        {
            int bits = ProfileInfo.MaxPassphraseBits(_passphrase.Text);
            if (bits >= ProfileInfo.QuantumSafeBits) return true;
            return AskToContinue("This passphrase is not quantum safe",
                $"It is at most {bits} bits (about {bits / 2} against a quantum search). The mark is " +
                $"{ProfileInfo.QuantumSafeBits} bits. Words and patterns make it weaker still.\n\n" +
                "To meet it, use about 20 random mixed characters or 28 random lowercase letters, " +
                "or choose a key file as the key source.",
                "Change passphrase", _passphrase);
        }

        if (Provider is { IsQuantumSafe: false } provider)
            return AskToContinue($"{provider.DisplayName} is not quantum safe",
                "It wraps the data key with RSA, which a large quantum computer could break.\n\n" +
                "Azure Managed HSM, Google Cloud KMS and AWS KMS wrap with AES.",
                "Change key source", _source);
        return true;
    }

    private bool AskToContinue(string heading, string text, string changeLabel, Control toChange)
    {
        var change = new TaskDialogButton(changeLabel);
        var proceed = new TaskDialogButton("Continue anyway");
        var page = new TaskDialogPage
        {
            Caption = Text, Heading = heading, Text = text, Icon = TaskDialogIcon.Warning,
            Buttons = { change, proceed }, DefaultButton = change, AllowCancel = true,
        };
        if (ShowWarning(this, page) == proceed) return true;

        toChange.Focus();
        if (toChange is TextBox box) box.SelectAll();
        SetStatus($"Nothing was created. {changeLabel}, then press GO.", Color.DarkOrange);
        return false;
    }

    private async Task RunLocalAsync(KeyMethod method)
    {
        bool encrypting = _encrypt.Checked;
        int profile = SelectedProfile;
        string input = _input.Text, keyPath = _keyFile.Text.Trim();
        string passphrase = _passphrase.Text, recipient = _recipient.Text.Trim();

        SetBusy(true);
        SetStatus($"{(encrypting ? "Encrypting" : "Decrypting")} with AQS-CS-{profile}...", Color.Black);
        try
        {
            var timer = Stopwatch.StartNew();
            string result = await Task.Run(() =>
            {
                byte[]? fileKey = KeyMethods.UsesKeyFile(method) ? KeyFiles.Load(keyPath) : null;
                try
                {
                    var material = new KeyMaterial(passphrase, fileKey, recipient);
                    return encrypting
                        ? AqsCrypto.EncryptWith(method, profile, input, material)
                        : AqsCrypto.DecryptWith(profile, input, material);
                }
                finally { if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey); }
            });
            if (KeyMethods.UsesKeyFile(method)) Settings.SaveKeyName(KeyFileSetting, keyPath);
            _output.Text = result;
            _copy.Enabled = _reuse.Enabled = result.Length > 0;
            SetStatus($"{(encrypting ? "Encrypted" : "Decrypted")} successfully with AQS-CS-{profile} and " +
                      $"{KeyMethods.Name(method)} in {timer.ElapsedMilliseconds} ms.", Color.DarkGreen);
        }
        catch (CryptographicException)
        {
            Fail("Decryption failed: the passphrase or key is wrong, or the value was changed or cut off.");
        }
        catch (Exception ex)
        {
            Fail(ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private bool ValidateLocal(KeyMethod method)
    {
        if (KeyMethods.UsesKeyFile(method) && !File.Exists(_keyFile.Text.Trim()))
            return Invalid(_keyFile, "Choose a key file, or create a new one.");
        if (method == KeyMethod.MlKem && !MLKem.IsSupported)
            return Invalid(_source, "ML-KEM needs Windows 11 24H2 or Server 2025. It is not available here.");
        return true;
    }

    private void BrowseKeyFile()
    {
        using var dialog = new OpenFileDialog { Filter = "AQS key files (*.aqskey)|*.aqskey|All files (*.*)|*.*" };
        if (dialog.ShowDialog(this) == DialogResult.OK) _keyFile.Text = dialog.FileName;
    }

    private void NewKeyFile()
    {
        using var dialog = new SaveFileDialog
        {
            Filter = "AQS key files (*.aqskey)|*.aqskey", FileName = "my-key.aqskey", OverwritePrompt = false,
        };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            KeyFiles.Create(dialog.FileName);
            _keyFile.Text = dialog.FileName;
            SetStatus("Key file created. Back it up: without it, values encrypted with it cannot be recovered.",
                Color.DarkGreen);
        }
        catch (Exception ex) when (ex is KeyFileException or IOException or UnauthorizedAccessException)
        {
            Fail(ex.Message);
        }
    }

    private void CopyKemKey()
    {
        if (!MLKem.IsSupported)
        {
            SetStatus("ML-KEM is not available on this computer.", Color.Firebrick);
            return;
        }
        try
        {
            using MLKem key = RecipientKeyStore.LoadOrCreate();
            Clipboard.SetText(RecipientKeyStore.PublicKeyPem(key));
            SetStatus("Public key copied. Anyone who has it can encrypt values that only this PC can open.",
                Color.DarkGreen);
        }
        catch (Exception ex) when (ex is KeyFileException or IOException or ExternalException or CryptographicException)
        {
            SetStatus(ex.Message, Color.Firebrick);
        }
    }

    private async Task RunJwtAsync()
    {
        JwtSource source = JwtMode;
        bool creating = _encrypt.Checked, encrypt = _jwtEncrypt.Checked;
        int profile = SelectedProfile, minutes = (int)_lifetime.Value;
        string input = _input.Text, passphrase = _passphrase.Text, trustedPem = _trustedKey.Text.Trim();

        SetBusy(true);
        SetStatus(creating ? "Creating the token..." : "Verifying the token...", Color.Black);
        try
        {
            string result = await Task.Run(() => (source, creating) switch
            {
                (JwtSource.Hs512, true) => CreateHs512(),
                (JwtSource.Hs512, false) => Jwt.VerifyHs512(
                    Jwt.LooksSigned(input) ? input : AqsCrypto.Decrypt(profile, input, passphrase), passphrase),
                (_, true) => CreateMlDsa(),
                _ => VerifyMlDsa(),
            });
            _output.Text = result;
            _copy.Enabled = true;
            _reuse.Enabled = creating; // a verification report is not a token
            SetStatus(creating
                ? encrypt ? $"Signed token created and encrypted with AQS-CS-{profile}." : "Signed token created (not encrypted: anyone can read its claims)."
                : "Token verified.", Color.DarkGreen);
        }
        catch (CryptographicException)
        {
            Fail("Could not open the token: the passphrase is wrong, or the token was changed or cut off.");
        }
        catch (Exception ex)
        {
            Fail(ex.Message);
        }
        finally
        {
            SetBusy(false);
        }

        string CreateHs512()
        {
            string token = Jwt.CreateHs512(input, minutes, passphrase);
            return encrypt ? AqsCrypto.Encrypt(profile, token, passphrase) : token;
        }

        string CreateMlDsa()
        {
            using MLDsa key = SigningKeyStore.LoadOrCreate();
            string token = Jwt.CreateMlDsa(input, minutes, key);
            return encrypt ? AqsCrypto.IssueJwe(profile, token, passphrase) : token;
        }

        string VerifyMlDsa()
        {
            string token = Jwt.LooksSigned(input) ? input : AqsCrypto.OpenJwe(input, passphrase);
            if (trustedPem.Length == 0 && !SigningKeyStore.Exists)
                throw new JwtException("This PC has no signing key. Paste the issuer's public key.");
            using MLDsa key = trustedPem.Length > 0 ? Jwt.ImportPublicKey(trustedPem) : SigningKeyStore.LoadOrCreate();
            return Jwt.VerifyMlDsa(token, key);
        }
    }

    private bool ValidateJwt()
    {
        bool creating = _encrypt.Checked;
        JwtSource source = JwtMode;
        int profile = SelectedProfile;

        if (source == JwtSource.MlDsa && !MLDsa.IsSupported)
            return Invalid(_source, "ML-DSA needs Windows 11 24H2 or Server 2025. It is not available here.");
        if (_input.TextLength == 0)
            return Invalid(_input, creating ? "Enter the claims as JSON, or press Sample claims." : "Paste a token to verify.");
        if (creating && _input.TextLength > MaxInputLength)
            return Invalid(_input, $"The claims are too long (limit {MaxInputLength:N0} characters).");

        bool needsPassphrase, encrypted;
        if (creating)
        {
            encrypted = _jwtEncrypt.Checked;
            needsPassphrase = source == JwtSource.Hs512 || encrypted;
        }
        else if (source == JwtSource.Hs512)
        {
            encrypted = !Jwt.LooksSigned(_input.Text);
            needsPassphrase = true;
            if (encrypted)
            {
                try
                {
                    profile = AqsCrypto.ReadProfile(_input.Text);
                    if (AqsCrypto.ReadMethod(_input.Text) != KeyMethod.Pbkdf2)
                        return Invalid(_source, "That value needs a different key source, not JWT.");
                }
                catch (FormatException ex) { return Invalid(_input, ex.Message); }
                SelectProfile(profile);
            }
        }
        else
        {
            encrypted = !Jwt.LooksSigned(_input.Text);
            needsPassphrase = encrypted;
            if (encrypted)
            {
                if (!AqsCrypto.TryReadJweProfile(_input.Text, out profile))
                    return Invalid(_input, "Paste a signed JWT or an AQS encrypted JWT (JWE).");
                SelectProfile(profile);
            }
        }

        if (needsPassphrase && _passphrase.TextLength == 0) return Invalid(_passphrase, "Enter a passphrase.");
        if (needsPassphrase && creating &&
            (_passphrase.TextLength < MinPassphraseLength || string.IsNullOrWhiteSpace(_passphrase.Text)))
            return Invalid(_passphrase, $"Use a passphrase of at least {MinPassphraseLength} characters.");
        if (encrypted && !AqsCrypto.IsSupported(profile))
            return Invalid(_profile, $"AQS-CS-{profile} needs KMAC256, which this computer does not have.");
        return true;
    }

    /// <summary>Fills the box with 256 random bits and reveals it, because it has to be saved to be of any use.</summary>
    private void GeneratePassphrase()
    {
        if (_passphrase.TextLength > 0)
        {
            var replace = new TaskDialogButton("Replace");
            var keep = new TaskDialogButton("Keep current");
            var page = new TaskDialogPage
            {
                Caption = Text, Heading = "Replace the passphrase?",
                Text = "Values already encrypted with the current one still need it to be decrypted.",
                Icon = TaskDialogIcon.Warning, Buttons = { replace, keep }, DefaultButton = keep, AllowCancel = true,
            };
            if (ShowWarning(this, page) != replace) return;
        }

        byte[] random = RandomNumberGenerator.GetBytes(32);
        _passphrase.Text = Convert.ToBase64String(random);
        CryptographicOperations.ZeroMemory(random);
        _show.Checked = true;
        _passphrase.Focus();
        _passphrase.SelectAll();
        SetStatus("Passphrase generated. Save it in a password manager NOW (Ctrl+C copies it): " +
                  "it is not stored, and without it the value cannot be decrypted.", Color.DarkOrange);
    }

    private void InsertSampleClaims()
    {
        if (_input.TextLength > 0 && !Confirm("Replace the current input with sample claims?")) return;
        _input.Text = Jwt.SampleClaims();
        SetStatus("Sample claims added. \"iat\", \"exp\" and \"jti\" are filled in when you press GO.", Color.Black);
    }

    private void CopyPublicKey()
    {
        if (!MLDsa.IsSupported)
        {
            SetStatus("ML-DSA is not available on this computer.", Color.Firebrick);
            return;
        }
        try
        {
            using MLDsa key = SigningKeyStore.LoadOrCreate();
            Clipboard.SetText(Jwt.PublicKeyPem(key));
            SetStatus("Public key copied. Give it to whoever must verify your tokens; it is not secret.", Color.DarkGreen);
        }
        catch (Exception ex) when (ex is JwtException or IOException or ExternalException or CryptographicException)
        {
            SetStatus(ex.Message, Color.Firebrick);
        }
    }

    private bool ValidateRequest()
    {
        _errors.Clear();
        int profile = SelectedProfile;
        if (JwtMode != JwtSource.None) return ValidateJwt();

        if (_input.TextLength == 0)
            return Invalid(_input, _encrypt.Checked ? "Enter a value to encrypt." : "Paste an encrypted value to decrypt.");
        if (_encrypt.Checked && _input.TextLength > MaxInputLength)
            return Invalid(_input, $"The value is too long to encrypt (limit {MaxInputLength:N0} characters).");
        if (Provider is { } provider && !provider.IsValidKeyName(_kmsKey.Text.Trim()))
            return Invalid(_kmsKey, $"Enter the key name as {provider.KeyNameFormat}");
        if (Method is { } local && !ValidateLocal(local)) return false;
        bool needsPassphrase = Method is { } m && KeyMethods.UsesPassphrase(m);
        if (needsPassphrase && _passphrase.TextLength == 0)
            return Invalid(_passphrase, "Enter a passphrase.");
        if (needsPassphrase && _encrypt.Checked && (_passphrase.TextLength < MinPassphraseLength || string.IsNullOrWhiteSpace(_passphrase.Text)))
            return Invalid(_passphrase, $"Use a passphrase of at least {MinPassphraseLength} characters to encrypt.");

        if (_decrypt.Checked)
        {
            if (AqsCrypto.TryReadJweProfile(_input.Text, out _))
                return Invalid(_source, $"It needs {MlDsaName}: select it as the key source.");
            string? wrongSource;
            try
            {
                profile = AqsCrypto.ReadProfile(_input.Text);
                wrongSource = WrongSourceMessage(_input.Text);
            }
            catch (FormatException ex) { return Invalid(_input, ex.Message); }
            SelectProfile(profile);
            if (wrongSource is not null) return Invalid(_source, wrongSource);
        }

        if (!AqsCrypto.IsSupported(profile))
            return Invalid(_profile, $"AQS-CS-{profile} needs KMAC256 (Windows 11 24H2 or Server 2025). " +
                                     (_encrypt.Checked ? "Choose AQS-CS-16 or lower on this computer."
                                                       : "This value cannot be decrypted on this computer."));
        return true;
    }

    private void SelectProfile(int profile) => _profile.SelectedIndex = Array.IndexOf(AqsCrypto.Profiles, profile);

    /// <summary>When the input is an encrypted value, switches to Decrypt and selects its profile.</summary>
    private void DetectToken()
    {
        JwtSource jwt = JwtMode;
        if (AqsCrypto.TryReadJweProfile(_input.Text, out int jweProfile))
        {
            _decrypt.Checked = true;
            SelectProfile(jweProfile);
            SetStatus($"Detected an encrypted JWT (AQS-CS-{jweProfile}). " +
                      (jwt == JwtSource.MlDsa ? "Press GO to open it." : $"It needs {MlDsaName}: select it as the key source."),
                      Color.DarkBlue);
            return;
        }
        // A plain JWT is only treated as one in a JWT source; elsewhere it is just text to encrypt.
        if (jwt != JwtSource.None && Jwt.LooksSigned(_input.Text))
        {
            _decrypt.Checked = true;
            SetStatus("Detected a signed JWT. Press GO to verify it.", Color.DarkBlue);
            return;
        }
        if (!AqsCrypto.TryDetectProfile(_input.Text, out int profile)) return;
        _decrypt.Checked = true;
        SelectProfile(profile);
        string next;
        try
        {
            // Among local methods the value says which one it needs. Cloud and JWT sources are never switched.
            if (Method is not null && AqsCrypto.ReadMethod(_input.Text) is { } needed && Method != needed)
                _source.SelectedIndex = (int)needed;
            bool wantsPassphrase = Method is { } m && KeyMethods.UsesPassphrase(m);
            next = WrongSourceMessage(_input.Text)
                ?? (wantsPassphrase && _passphrase.TextLength == 0 ? "Enter the passphrase and press GO."
                    : "Press GO to decrypt.");
        }
        catch (FormatException ex) { next = ex.Message; }
        SetStatus($"Detected a value encrypted with AQS-CS-{profile}. {next}", Color.DarkBlue);
    }

    /// <summary>Null when the selected key source can open the value; otherwise what to select.</summary>
    private string? WrongSourceMessage(string token)
    {
        if (AqsCrypto.ReadMethod(token) is { } method)
        {
            bool usable = Method == method || (JwtMode == JwtSource.Hs512 && method == KeyMethod.Pbkdf2);
            return usable ? null : $"It needs {KeyMethods.Name(method)}: select it as the key source.";
        }

        string reference = AqsCrypto.ReadKeyReference(token);
        IKeyWrapper? needed = _wrappers.FirstOrDefault(w => w.IsValidKeyName(reference));
        if (needed is null) return "It names a cloud key that this app does not recognise.";
        return ReferenceEquals(needed, Provider) ? null : $"It needs {needed.DisplayName}: select it as the key source.";
    }

    private void OnModeChanged()
    {
        bool encrypting = _encrypt.Checked;
        OnRequestChanged();
        UpdateLayoutForSource();
        RefreshGuide();
        if (encrypting) SelectProfile(_encryptProfile);
        else DetectToken();
    }

    private Control BuildGuide()
    {
        foreach (var useCase in ProfileInfo.UseCases) _useCase.Items.Add(useCase.Name);
        _useCase.SelectedIndex = 0;

        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Right, Width = 440, ColumnCount = 1, RowCount = 5, Padding = new Padding(0, 8, 12, 8),
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int row = 0; row < 4; row++) panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        _advice.MaximumSize = new Size(420, 0);
        panel.Controls.Add(Label("Which profile? Pick your use case:"), 0, 0);
        panel.Controls.Add(_useCase, 0, 1);
        panel.Controls.Add(_advice, 0, 2);
        panel.Controls.Add(_useAdvice, 0, 3);
        panel.Controls.Add(_details, 0, 4);
        return panel;
    }

    private void RefreshGuide()
    {
        var useCase = ProfileInfo.UseCases[_useCase.SelectedIndex];
        _advice.Text = $"Recommended: AQS-CS-{useCase.Profile}. {useCase.Why}";
        _useAdvice.Text = $"Use AQS-CS-{useCase.Profile}";
        _useAdvice.Enabled = _encrypt.Checked && SelectedProfile != useCase.Profile;
        // The strength estimate is advice for new values, so it is left out when decrypting.
        _details.Text = ProfileInfo.Describe(SelectedProfile, _encrypt.Checked ? _passphrase.Text : null, Provider,
            Method ?? KeyMethod.Pbkdf2);
        if (JwtMode != JwtSource.None) _details.Text = JwtGuide() + _details.Text;
    }

    private string JwtGuide() => (JwtMode == JwtSource.Hs512
        ? "JWT SIGNED WITH HS512\r\nHMAC-SHA-512 with a key derived from your passphrase (PBKDF2, 600,000 rounds). " +
          "Anyone who can verify can also create tokens. Symmetric, so not broken by known quantum attacks; " +
          "strength is limited by the passphrase.\r\n\"Encrypt the token\" gives an AQS Console value, not a JWE."
        : "JWT SIGNED WITH ML-DSA-87 (FIPS 204)\r\nQuantum-safe signature based on module lattices. The private " +
          "key stays on this PC, protected for your Windows user; verifiers need only the public key.\r\n" +
          "\"Encrypt the token\" issues a JWE with AQS-specific \"alg\" and \"enc\" values, so standard JWT " +
          "libraries cannot open it.") + "\r\n\r\n--- Encryption layer (only if the token is encrypted) ---\r\n\r\n";

    private bool Invalid(Control control, string message)
    {
        _errors.SetError(control, message);
        SetStatus(message, Color.Firebrick);
        control.Focus();
        return false;
    }

    private void Fail(string message)
    {
        SetStatus(message, Color.Firebrick);
        MessageBox.Show(this, message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    private bool Confirm(string message) => MessageBox.Show(this, message, Text,
        MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;

    private void OnRequestChanged()
    {
        _errors.Clear();
        if (_output.TextLength == 0) return;
        _output.Clear();
        _copy.Enabled = _reuse.Enabled = false;
        SetStatus("Request changed. Press GO to run it.", Color.Black);
    }

    private void CopyOutput()
    {
        try
        {
            Clipboard.SetText(_output.Text);
            SetStatus($"Copied {_output.TextLength:N0} characters to the clipboard.", Color.DarkGreen);
        }
        catch (ExternalException)
        {
            SetStatus("The clipboard is busy in another program. Try Copy again.", Color.Firebrick);
        }
    }

    private void ReuseOutput()
    {
        string value = _output.Text;
        bool wasEncrypting = _encrypt.Checked;
        (wasEncrypting ? _decrypt : _encrypt).Checked = true;
        _input.Text = value;
        // Detection may override the mode, for example when the decrypted text is itself an encrypted value.
        SetStatus($"Output moved to input. Press GO to {(_decrypt.Checked ? "decrypt" : "encrypt")} it.", Color.Black);
    }

    private void ClearAll()
    {
        if (_input.TextLength + _passphrase.TextLength + _output.TextLength == 0) return;
        if (!Confirm("Clear the input, passphrase and output?")) return;
        _input.Clear();
        _passphrase.Clear();
        _output.Clear();
        _copy.Enabled = _reuse.Enabled = false;
        _show.Checked = false;
        SetStatus("Cleared.", Color.Black);
        _input.Focus();
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        _layout.Enabled = !busy;
        _progress.Visible = busy;
        UseWaitCursor = busy;
    }

    private void SetStatus(string message, Color color)
    {
        _status.Text = message;
        _status.ForeColor = color;
        _status.ToolTipText = message;
    }

    private void AddRow(Control control, float percent = 0)
    {
        _layout.RowStyles.Add(percent > 0 ? new RowStyle(SizeType.Percent, percent) : new RowStyle(SizeType.AutoSize));
        _layout.Controls.Add(control, 0, _layout.RowCount++);
    }

    private static Label Label(string text) =>
        new() { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 3, 3) };

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var panel = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(0, 4, 0, 4) };
        panel.Controls.AddRange(controls);
        return panel;
    }

    private static TextBox MultilineBox(string name, bool readOnly) => new()
    {
        Name = name,
        Multiline = true,
        ReadOnly = readOnly,
        ScrollBars = ScrollBars.Vertical,
        Dock = DockStyle.Fill,
        AcceptsReturn = !readOnly,
        Font = new Font("Consolas", 10f),
    };
}
