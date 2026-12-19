//go:build windows

package diagnostics

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTextKeepsOriginalEvidenceWithoutGuessedCause(t *testing.T) {
	original := "SCM.OpenService\n*syscall.Errno: Access is denied.\ncode=5 hex=0x00000005\nendpoint=server.example:5555"
	report := Report{CreatedAt: time.Now(), Overall: "failure", Checks: []Check{{Name: "SCM", Level: LevelFail, Detail: original}}, Debug: "raw-native-details"}
	text := report.Text()
	if !strings.Contains(text, original) || !strings.Contains(text, "raw-native-details") {
		t.Fatal("raw diagnostic data lost")
	}
	if strings.Contains(text, "Вероятная причина") || strings.Contains(text, "адрес сервера в отчёт не включены") {
		t.Fatal("guessed or incorrect report text")
	}
}

func TestRunWithRoutingModeFullTunnelReportsPassCheckWithoutBundle(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	report := RunWithRoutingMode(ctx, "", "https://routing.example/profile", "missing-cache", "", true)
	foundMode := false
	for _, check := range report.Checks {
		if check.Name == "Режим маршрутизации" {
			foundMode = true
			if check.Level != LevelPass {
				t.Fatalf("Режим маршрутизации level = %s, want pass", check.Level)
			}
			wantDetail := "Полный туннель (TUN) — весь публичный IPv4/IPv6 и DNS изолированы через VPN (WFP + Metric=0, LAN сохранён, правила Direct/Block отключены)"
			if check.Detail != wantDetail {
				t.Fatalf("Режим маршрутизации detail = %q, want %q", check.Detail, wantDetail)
			}
		}
		if check.Name == "Routing bundle" && check.Level == LevelFail {
			t.Fatalf("Full Tunnel diagnostics must not fail on missing routing bundle: %+v", check)
		}
		if check.Name == "DNS/маршрут Direct" {
			t.Fatalf("Full Tunnel diagnostics must not include Split Direct check: %+v", check)
		}
	}
	if !foundMode {
		t.Fatalf("expected Режим маршрутизации check in report: %+v", report.Checks)
	}
}
