$env:SECUREMSG_PROFILE="user3"
dotnet build SecureMessenger.Client -f net10.0-windows10.0.19041.0
dotnet build SecureMessenger.Client -t:Run -f net10.0-windows10.0.19041.0
