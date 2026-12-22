// A department may be named in any alphabet. A Windows console prints those letters only when it is told that they are coming.
if (OperatingSystem.IsWindows()) try { Console.OutputEncoding = new System.Text.UTF8Encoding(false); } catch (IOException) { }
return SonsetSeal.CliApp.Run(args, Console.Out, Console.Error);
