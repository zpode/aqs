// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
namespace AqsConsole;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}
