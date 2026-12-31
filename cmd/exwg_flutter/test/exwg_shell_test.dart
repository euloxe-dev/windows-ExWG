import 'package:exwg_windows/core_client.dart';
import 'package:exwg_windows/main.dart';
import 'package:exwg_windows/models.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async {
    final defaultComparator = goldenFileComparator;
    if (defaultComparator is LocalFileComparator) {
      goldenFileComparator = _TolerantGoldenComparator(
        defaultComparator.basedir.resolve('exwg_shell_test.dart'),
        maxDiffPercent: .02,
      );
    }
    await (FontLoader(
      'ExWGSans',
    )..addFont(rootBundle.load('assets/fonts/Roboto-Regular.ttf'))).load();
    await (FontLoader(
      'MaterialIcons',
    )..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'))).load();
  });

  testWidgets('shell keeps stable navigation and fixed connection orb', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1220, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      ExWGApp(
        backend: PreviewBackend(delay: Duration.zero),
        initialLanguage: AppLanguage.ru,
        persistLanguage: false,
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Ex WG'), findsOneWidget);
    expect(find.byKey(const ValueKey('sidebar-version')), findsOneWidget);
    expect(find.text('v0.0.0'), findsOneWidget);
    expect(find.text('Диагностика'), findsNothing);
    expect(find.text('Подключение'), findsOneWidget);
    expect(tester.getSize(find.byKey(const ValueKey('sidebar'))).width, 224);
    expect(tester.getSize(find.byType(ConnectionOrb)), const Size(184, 184));
    expect(
      tester.getSize(find.byKey(const ValueKey('profiles-panel'))).height,
      340,
    );
    expect(find.byKey(const ValueKey('traffic-summary')), findsOneWidget);
    expect(find.text('Добавить .conf / .zip'), findsOneWidget);
    expect(find.text('Добавить QR'), findsOneWidget);
    expect(find.text('Ex WG Main'), findsNWidgets(2));
    expect(find.text('Reserve'), findsOneWidget);
    expect(find.text('AmneziaWG 3.1'), findsOneWidget);
    expect(find.text('AmneziaWG 2.1'), findsOneWidget);
    expect(find.byKey(const ValueKey('edit-nexus-1')), findsOneWidget);
    expect(find.byKey(const ValueKey('delete-nexus-1')), findsOneWidget);
    expect(find.byTooltip('Изменить'), findsNWidgets(2));
    expect(find.byTooltip('Удалить'), findsNWidgets(2));
    expect(find.byIcon(Icons.file_download_outlined), findsNothing);

    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('sidebar')),
        matching: find.text('Правила'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Правила / Маршрутизация'), findsOneWidget);
    expect(tester.getSize(find.byKey(const ValueKey('sidebar'))).width, 224);

    for (var i = 0; i < 5; i++) {
      await tester.tap(find.byKey(const ValueKey('sidebar-version')));
    }
    await tester.pumpAndSettle();
    expect(find.text('Диагностика'), findsOneWidget);
    expect(find.text('Диагностика / Debug'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('hide-diagnostics')));
    await tester.pumpAndSettle();
    expect(find.text('Диагностика'), findsNothing);
    expect(find.text('Подключение'), findsOneWidget);

    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('profile hot switch keeps its position', (tester) async {
    tester.view.physicalSize = const Size(1080, 720);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final backend = PreviewBackend(delay: Duration.zero);

    await tester.pumpWidget(
      ExWGApp(
        backend: backend,
        initialLanguage: AppLanguage.ru,
        persistLanguage: false,
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Reserve'));
    await tester.pumpAndSettle();

    expect(find.text('Ex WG Main'), findsOneWidget);
    expect(find.text('Reserve'), findsNWidgets(2));
    final firstProfile = tester.getTopLeft(find.text('Ex WG Main')).dy;
    final secondProfile = tester.getTopLeft(find.text('Reserve').last).dy;
    expect(firstProfile, lessThan(secondProfile));
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('routing rule can move from Direct to Proxy', (tester) async {
    tester.view.physicalSize = const Size(1220, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final backend = PreviewBackend(delay: Duration.zero);

    await tester.pumpWidget(
      ExWGApp(
        backend: backend,
        initialLanguage: AppLanguage.ru,
        persistLanguage: false,
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('sidebar')),
        matching: find.text('Правила'),
      ),
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Direct'));
    await tester.tap(find.text('Direct'));
    await tester.pumpAndSettle();
    final apple = find.byKey(const ValueKey('routing-rule-geosite:apple'));
    await tester.ensureVisible(apple);
    await tester.tap(
      find.descendant(
        of: apple,
        matching: find.byType(PopupMenuButton<String>),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Proxy').last);
    await tester.pumpAndSettle();

    expect(backend.lastSavedOverrides, contains('proxy geosite:apple'));
    expect(backend.lastSavedOverrides, isNot(contains('direct geosite:apple')));
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('render home preview', (tester) async {
    tester.view.physicalSize = const Size(1220, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      RepaintBoundary(
        child: ExWGApp(
          backend: PreviewBackend(delay: Duration.zero),
          initialLanguage: AppLanguage.ru,
          persistLanguage: false,
        ),
      ),
    );
    await tester.pumpAndSettle();
    await expectLater(
      find.byType(ExWGShell),
      matchesGoldenFile('goldens/exwg-home.png'),
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('render routing package details', (tester) async {
    tester.view.physicalSize = const Size(1220, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      RepaintBoundary(
        child: ExWGApp(
          backend: PreviewBackend(delay: Duration.zero),
          initialLanguage: AppLanguage.ru,
          persistLanguage: false,
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('sidebar')),
        matching: find.text('Правила'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Состав routing-пакета'), findsOneWidget);
    expect(find.text('GeoSite'), findsOneWidget);
    expect(find.text('GeoIP'), findsOneWidget);
    expect(find.text('Block / Proxy / Direct'), findsOneWidget);
    expect(find.text('Домен, затем IP'), findsOneWidget);
    expect(find.textContaining('FakeDNS'), findsNothing);
    expect(find.textContaining('Global proxy'), findsNothing);
    expect(find.textContaining('полный DAT'), findsNothing);
    expect(find.text('Совместимость и дополнительные поля'), findsNothing);
    await expectLater(
      find.byType(ExWGShell),
      matchesGoldenFile('goldens/exwg-rules.png'),
    );
    await tester.ensureVisible(
      find.text('Локальные правила для всех конфигураций'),
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('new-routing-rule')), findsOneWidget);
    expect(find.byKey(const ValueKey('add-routing-rule')), findsOneWidget);
    await expectLater(
      find.byType(ExWGShell),
      matchesGoldenFile('goldens/exwg-rules-editor.png'),
    );
    await tester.ensureVisible(find.text('Direct'));
    await tester.tap(find.text('Direct'));
    await tester.pumpAndSettle();
    expect(find.textContaining('geosite:private'), findsOneWidget);

    await tester.ensureVisible(find.byKey(const ValueKey('routing-search')));
    await tester.enterText(
      find.byKey(const ValueKey('routing-search')),
      'github',
    );
    await tester.pumpAndSettle();
    expect(find.text('geosite:github'), findsOneWidget);
    expect(find.text('geosite:private'), findsNothing);

    await tester.ensureVisible(
      find.byKey(const ValueKey('route-check-domain')),
    );
    await tester.enterText(
      find.byKey(const ValueKey('route-check-domain')),
      'updates.cdn-apple.com',
    );
    final routeCheckButton = find.widgetWithText(FilledButton, 'Проверить');
    await tester.ensureVisible(routeCheckButton);
    await tester.pumpAndSettle();
    await tester.tap(routeCheckButton);
    await tester.pumpAndSettle();
    expect(find.textContaining('updates.cdn-apple.com'), findsWidgets);
    expect(find.textContaining('140.82.121.4'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('minimum window size has no layout overflow', (tester) async {
    tester.view.physicalSize = const Size(980, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      ExWGApp(
        backend: PreviewBackend(delay: Duration.zero),
        initialLanguage: AppLanguage.ru,
        persistLanguage: false,
      ),
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(
      tester.getSize(find.byKey(const ValueKey('profiles-panel'))).height,
      274,
    );

    await tester.tap(find.byKey(const ValueKey('home-mode-tun')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.byKey(const ValueKey('home-tun-badge')), findsOneWidget);
    expect(
      tester.getSize(find.byKey(const ValueKey('profiles-panel'))).height,
      274,
    );

    await tester.tap(
      find.descendant(
        of: find.byKey(const ValueKey('sidebar')),
        matching: find.text('Правила'),
      ),
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text('Пауза · TUN'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('rules-mode-split')));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text('Активна'), findsOneWidget);

    ScaffoldMessenger.of(
      tester.element(find.byType(ExWGShell)),
    ).clearSnackBars();
    await tester.pumpAndSettle();

    for (var i = 0; i < 5; i++) {
      await tester.tap(find.byKey(const ValueKey('sidebar-version')));
    }
    await tester.pumpAndSettle();
    expect(find.text('Диагностика / Debug'), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('language switch translates the complete shell', (tester) async {
    tester.view.physicalSize = const Size(1220, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    await tester.pumpWidget(
      ExWGApp(
        backend: PreviewBackend(delay: Duration.zero),
        initialLanguage: AppLanguage.ru,
        persistLanguage: false,
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('EN'));
    await tester.pumpAndSettle();
    expect(find.text('Connection'), findsOneWidget);
    expect(find.text('Profiles'), findsOneWidget);
    expect(find.text('Home'), findsOneWidget);
    final sidebarRules = find.descendant(
      of: find.byKey(const ValueKey('sidebar')),
      matching: find.text('Rules'),
    );
    expect(sidebarRules, findsOneWidget);
    expect(find.text('Diagnostics'), findsNothing);
    await expectLater(
      find.byType(ExWGShell),
      matchesGoldenFile('goldens/exwg-home-en.png'),
    );

    await tester.tap(sidebarRules);
    await tester.pumpAndSettle();
    expect(find.text('Rules / Routing'), findsOneWidget);
    expect(find.text('Routing package contents'), findsOneWidget);

    for (var i = 0; i < 5; i++) {
      await tester.tap(find.byKey(const ValueKey('sidebar-version')));
    }
    await tester.pumpAndSettle();
    expect(find.text('Diagnostics'), findsOneWidget);
    expect(find.text('Diagnostics / Debug'), findsOneWidget);
    expect(find.text('Run check'), findsOneWidget);
    expect(find.text('Save TXT'), findsOneWidget);
    expect(find.text('Hide'), findsOneWidget);

    await tester.tap(find.text('RU'));
    await tester.pumpAndSettle();
    expect(find.text('Диагностика / Debug'), findsOneWidget);
    expect(find.text('Скрыть'), findsOneWidget);

    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'full tunnel mode toggles from home and rules and translates cleanly',
    (tester) async {
      tester.view.physicalSize = const Size(1220, 760);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final backend = PreviewBackend(delay: Duration.zero);

      await tester.pumpWidget(
        ExWGApp(
          backend: backend,
          initialLanguage: AppLanguage.ru,
          persistLanguage: false,
        ),
      );
      await tester.pumpAndSettle();

      // Initial state: Split ("Правила") active, TUN badge hidden, connected.
      expect(find.byKey(const ValueKey('home-routing-mode')), findsOneWidget);
      expect(find.byKey(const ValueKey('home-mode-split')), findsOneWidget);
      expect(find.byKey(const ValueKey('home-mode-tun')), findsOneWidget);
      expect(find.byKey(const ValueKey('home-tun-badge')), findsNothing);
      expect(find.text('AWG'), findsOneWidget);
      expect(find.text('Подключено'), findsOneWidget);
      expect(find.text('Отключить'), findsOneWidget);

      // Hot-switch to Full TUN while connected from Home.
      await tester.tap(find.byKey(const ValueKey('home-mode-tun')));
      await tester.pumpAndSettle();
      expect(backend.fullTunnelChanges, [true]);
      expect(find.byKey(const ValueKey('home-tun-badge')), findsOneWidget);
      expect(find.text('AWG · TUN'), findsOneWidget);
      expect(find.text('Подключено'), findsOneWidget);
      expect(find.text('Отключить'), findsOneWidget);

      // Navigate to Rules page and verify Russian Full TUN copy + Paused badge.
      await tester.tap(
        find.descendant(
          of: find.byKey(const ValueKey('sidebar')),
          matching: find.text('Правила'),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.byKey(const ValueKey('rules-traffic-mode-card')),
        findsOneWidget,
      );
      expect(find.text('Режим маршрутизации'), findsOneWidget);
      expect(
        find.text(
          'Режим TUN: весь трафик и DNS идут напрямую через VPN. Правила Direct / Block временно отключены и сохранены.',
        ),
        findsOneWidget,
      );
      expect(find.text('Пауза · TUN'), findsOneWidget);
      expect(find.text('Активна'), findsNothing);

      // Switch language to EN and verify all Full TUN strings translate.
      await tester.tap(find.text('EN'));
      await tester.pumpAndSettle();
      expect(find.text('Traffic routing mode'), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('rules-mode-tun')),
          matching: find.text('Full TUN'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('rules-mode-split')),
          matching: find.text('Rules'),
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          'Full TUN mode: all traffic and DNS go strictly through VPN. Direct / Block rules are temporarily bypassed and preserved.',
        ),
        findsOneWidget,
      );
      expect(find.text('Paused · TUN'), findsOneWidget);
      expect(find.text('Active'), findsNothing);

      // Switch back to Split mode from Rules page.
      await tester.tap(find.byKey(const ValueKey('rules-mode-split')));
      await tester.pumpAndSettle();
      expect(backend.fullTunnelChanges, [true, false]);
      expect(find.text('Paused · TUN'), findsNothing);
      expect(find.text('Active'), findsOneWidget);
      expect(
        find.text('Split routing by rules (Direct / Proxy / Block).'),
        findsOneWidget,
      );

      // Return to Home and verify TUN badge is gone while still connected.
      await tester.tap(
        find.descendant(
          of: find.byKey(const ValueKey('sidebar')),
          matching: find.text('Home'),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('home-tun-badge')), findsNothing);
      expect(find.text('AWG'), findsOneWidget);
      expect(find.text('Connected'), findsOneWidget);

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  test('models parse fullTunnel with false default', () {
    expect(const UiState.empty().fullTunnel, isFalse);
    expect(const RoutingDetails.empty().fullTunnel, isFalse);

    final parsedState = UiState.fromJson(const {'fullTunnel': true});
    expect(parsedState.fullTunnel, isTrue);
    expect(parsedState.copyWith(fullTunnel: false).fullTunnel, isFalse);
    expect(UiState.fromJson(const {}).fullTunnel, isFalse);

    final parsedRouting = RoutingDetails.fromJson(const {'fullTunnel': true});
    expect(parsedRouting.fullTunnel, isTrue);
    expect(RoutingDetails.fromJson(const {}).fullTunnel, isFalse);
  });

  test('models parse useDoH and configDNS with safe defaults', () {
    expect(const UiState.empty().useDoH, isFalse);
    expect(const RoutingDetails.empty().useDoH, isFalse);
    expect(const RoutingDetails.empty().configDNS, isEmpty);

    final parsedState = UiState.fromJson(const {'useDoH': true});
    expect(parsedState.useDoH, isTrue);
    expect(parsedState.copyWith(useDoH: false).useDoH, isFalse);
    expect(UiState.fromJson(const {}).useDoH, isFalse);

    final parsedRouting = RoutingDetails.fromJson(const {
      'useDoH': true,
      'configDNS': ['10.66.64.1', '1.1.1.1'],
    });
    expect(parsedRouting.useDoH, isTrue);
    expect(parsedRouting.configDNS, const ['10.66.64.1', '1.1.1.1']);

    final defaultRouting = RoutingDetails.fromJson(const {});
    expect(defaultRouting.useDoH, isFalse);
    expect(defaultRouting.configDNS, isEmpty);
  });

  testWidgets(
    'DNS section defaults to .conf UDP mode and toggles DoH cleanly in RU and EN',
    (tester) async {
      tester.view.physicalSize = const Size(1220, 760);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      final backend = PreviewBackend(delay: Duration.zero);

      await tester.pumpWidget(
        ExWGApp(
          backend: backend,
          initialLanguage: AppLanguage.ru,
          persistLanguage: false,
        ),
      );
      await tester.pumpAndSettle();

      await tester.tap(
        find.descendant(
          of: find.byKey(const ValueKey('sidebar')),
          matching: find.text('Правила'),
        ),
      );
      await tester.pumpAndSettle();

      // Default collapsed DNS subtitle reflects UDP (.conf), not DoH (HTTPS).
      expect(
        find.text(
          'Direct: UDP · 77.88.8.8   /   Proxy: UDP · 1.1.1.1 (.conf)',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('DoH (HTTPS)'), findsNothing);

      // Expand DNS section and verify default UDP details and OFF switch.
      final dnsTitle = find.text('DNS');
      await tester.ensureVisible(dnsTitle);
      await tester.tap(dnsTitle);
      await tester.pumpAndSettle();

      expect(find.text('UDP · 77.88.8.8'), findsOneWidget);
      expect(find.text('UDP/TCP 53 · 1.1.1.1 (из .conf)'), findsOneWidget);
      expect(find.text('Использовать DoH (HTTPS)'), findsOneWidget);
      final dohSwitchFinder = find.byKey(const Key('dns-use-doh-switch'));
      expect(dohSwitchFinder, findsOneWidget);
      expect(tester.widget<Switch>(dohSwitchFinder).value, isFalse);

      // Toggle DoH ON and verify backend call + DoH details + snackbar.
      await tester.ensureVisible(dohSwitchFinder);
      await tester.tap(dohSwitchFinder);
      await tester.pumpAndSettle();

      expect(backend.useDoHChanges, [true]);
      expect(tester.widget<Switch>(dohSwitchFinder).value, isTrue);
      expect(
        find.text(
          'Direct: DoH (HTTPS) · 77.88.8.8   /   Proxy: DoH (HTTPS) · 8.8.8.8',
        ),
        findsOneWidget,
      );
      expect(
        find.text('DoH (HTTPS) · 77.88.8.8 · common.dot.dns.yandex.net'),
        findsOneWidget,
      );
      expect(find.text('DoH (HTTPS) · 8.8.8.8 · dns.google'), findsOneWidget);
      expect(find.text('DoH включён'), findsOneWidget);

      // Switch to EN and verify translated labels and description.
      await tester.tap(find.text('EN'));
      await tester.pumpAndSettle();
      expect(find.text('Use DoH (HTTPS)'), findsOneWidget);
      expect(find.text('Direct DNS (bypass VPN)'), findsOneWidget);
      expect(find.text('Proxy DNS (via VPN)'), findsOneWidget);
      expect(
        find.text(
          'Uses .conf DNS over UDP/TCP 53 inside the tunnel by default. Enable DoH only if your server does not rely on server-side DNS routing.',
        ),
        findsOneWidget,
      );

      // Toggle DoH OFF in EN and verify .conf UDP/TCP 53 copy and snackbar.
      await tester.ensureVisible(dohSwitchFinder);
      await tester.tap(dohSwitchFinder);
      await tester.pumpAndSettle();

      expect(backend.useDoHChanges, [true, false]);
      expect(tester.widget<Switch>(dohSwitchFinder).value, isFalse);
      expect(find.text('UDP/TCP 53 · 1.1.1.1 (from .conf)'), findsOneWidget);
      expect(find.text('Using .conf DNS (UDP/TCP 53)'), findsOneWidget);

      // Verify minimum window size has no layout overflow with DNS expanded.
      tester.view.physicalSize = const Size(980, 640);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('in-app update badge opens update dialog and installs update', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1220, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final backend = PreviewBackend(delay: Duration.zero)
      ..previewUpdate = const UpdateInfo(
        available: true,
        currentVersion: '0.0.0',
        latestVersion: '1.0.1',
        releaseNotes: '• Быстрое обновление в 1 клик',
        assetName: 'Ex-WG-Setup-1.0.1.exe',
        downloadUrl:
            'https://github.com/euloxe-dev/windows-ExWG/releases/download/v1.0.1/Ex-WG-Setup-1.0.1.exe',
        releasePageUrl:
            'https://github.com/euloxe-dev/windows-ExWG/releases/tag/v1.0.1',
        sha256:
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        publishedAt: '2026-11-08T00:00:00Z',
      );

    await tester.pumpWidget(
      ExWGApp(
        backend: backend,
        initialLanguage: AppLanguage.ru,
        persistLanguage: false,
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const ValueKey('check-updates-button')));
    await tester.pumpAndSettle();

    expect(find.text('Доступно обновление Ex WG'), findsOneWidget);
    expect(find.textContaining('1.0.1'), findsWidgets);
    expect(find.textContaining('Быстрое обновление в 1 клик'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('confirm-install-update')));
    await tester.pumpAndSettle();

    expect(backend.updateInstalled, isTrue);
    expect(find.byKey(const ValueKey('update-available-badge')), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}

class _TolerantGoldenComparator extends LocalFileComparator {
  _TolerantGoldenComparator(super.testFile, {required this.maxDiffPercent});

  final double maxDiffPercent;

  @override
  Future<bool> compare(Uint8List imageBytes, Uri golden) async {
    final result = await GoldenFileComparator.compareLists(
      imageBytes,
      await getGoldenBytes(golden),
    );
    if (result.diffPercent <= maxDiffPercent) {
      result.dispose();
      return true;
    }
    final error = await generateFailureOutput(result, golden, basedir);
    result.dispose();
    throw FlutterError(error);
  }
}
