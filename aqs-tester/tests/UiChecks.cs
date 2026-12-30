// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
namespace AqsConsole.Tests;

/// <summary>Drives the real window off screen. Warning dialogs are answered by the test.</summary>
internal static class UiChecks
{
    // Positions in the key source list.
    private const int Pbkdf2 = 0, MlKem = 5, Google = 6, Hsm = 7, Vault = 8, Aws = 9, JwtHs = 10, JwtMlDsa = 11;

    public static void Run()
    {
        var thread = new Thread(() =>
        {
            Application.EnableVisualStyles();
            FakeKeyService[] services = Fixtures.FakeServices();
            var form = new MainForm(services)
            {
                StartPosition = FormStartPosition.Manual, Location = new Point(-4000, -4000),
            };
            form.Shown += async (_, _) =>
            {
                try { await DriveAsync(form, services); }
                catch (Exception ex) { Check.That(false, $"UI run: {ex}"); }
                finally { form.Close(); }
            };
            Application.Run(form);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
    }

    private static async Task DriveAsync(MainForm form, FakeKeyService[] services)
    {
        T Get<T>(string name) where T : Control => (T)form.Controls.Find(name, searchAllChildren: true)[0];
        var input = Get<TextBox>("input");
        var output = Get<TextBox>("output");
        var passphrase = Get<TextBox>("passphrase");
        var source = Get<ComboBox>("source");
        var encrypt = Get<RadioButton>("encrypt");
        var decrypt = Get<RadioButton>("decrypt");
        var keyFile = Get<TextBox>("keyFile");
        var kmsKey = Get<TextBox>("kmsKey");

        int warnings = 0;
        bool proceed = true;
        form.ShowWarning = (_, page) =>
        {
            warnings++;
            return page.Buttons[proceed ? 1 : 0];
        };

        async Task<bool> Go()
        {
            Get<Button>("go").PerformClick();
            for (int i = 0; i < 1000 && output.TextLength == 0; i++) await Task.Delay(20);
            return output.TextLength > 0;
        }

        void Start(int index, string value)
        {
            encrypt.Checked = true;
            input.Clear();
            source.SelectedIndex = index;
            if (index is >= Google and <= Aws) kmsKey.Text = Fixtures.KeyFor(index - Google);
            keyFile.Text = Fixtures.KeyFile;
            passphrase.Text = Fixtures.StrongPassphrase;
            input.Text = value;
        }

        // Every encryption source: encrypt, use the output as input, decrypt.
        for (int index = Pbkdf2; index <= Aws; index++)
        {
            Start(index, $"value {index}");
            Check.That(await Go(), $"encrypt with {source.SelectedItem}");
            Get<Button>("reuse").PerformClick();
            Check.That(decrypt.Checked && await Go() && output.Text == $"value {index}",
                $"decrypt with {source.SelectedItem}");
        }

        Start(MlKem, "auto");
        await Go();
        string token = output.Text;
        source.SelectedIndex = Pbkdf2;
        input.Text = token;
        Check.That(source.SelectedIndex == MlKem && decrypt.Checked, "a pasted value selects its local source");

        Start(Google, "cloud");
        await Go();
        token = output.Text;
        source.SelectedIndex = Pbkdf2;
        int calls = services[0].Calls;
        input.Text = token;
        Check.That(source.SelectedIndex == Pbkdf2 && services[0].Calls == calls, "a cloud source is never auto-selected");

        foreach (int index in new[] { JwtHs, JwtMlDsa })
            foreach (bool wrap in new[] { true, false })
            {
                Start(index, Jwt.SampleClaims());
                Get<CheckBox>("jwtEncrypt").Checked = wrap;
                Check.That(await Go(), $"create token {index} encrypted={wrap}");
                Get<Button>("reuse").PerformClick();
                Check.That(await Go() && output.Text.StartsWith("SIGNATURE VERIFIED", StringComparison.Ordinal),
                    $"verify token {index} encrypted={wrap}");
            }
        Get<CheckBox>("jwtEncrypt").Checked = true;

        // Weak passphrase and RSA wrapping prompt before anything is created.
        proceed = false;
        foreach (int index in new[] { Pbkdf2, 1, 2, JwtHs, JwtMlDsa, Vault })
        {
            Start(index, index >= JwtHs ? Jwt.SampleClaims() : "weak");
            passphrase.Text = Fixtures.Passphrase;
            int before = warnings;
            Get<Button>("go").PerformClick();
            await Task.Delay(100);
            Check.That(warnings == before + 1 && output.TextLength == 0, $"warns and stops: {source.SelectedItem}");
        }
        proceed = true;
        Start(Pbkdf2, "weak");
        passphrase.Text = Fixtures.Passphrase;
        Check.That(await Go(), "continue anyway creates the value");

        passphrase.Text = "";
        Get<Button>("generate").PerformClick();
        Check.That(Convert.FromBase64String(passphrase.Text).Length == 32 && !passphrase.UseSystemPasswordChar,
            "Generate fills 32 random bytes and reveals them");
    }
}
