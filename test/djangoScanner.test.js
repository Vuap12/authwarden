import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

const L = (...l) => l.join('\n') + '\n';

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-django-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    return await runScan(dir, {});
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const route = (r, p, method = 'ANY') => r.routes.find(x => x.method === method && x.path === p);
const count = (r, id) => r.findings.filter(f => f.ruleId === id).length;

const VIEWS = L(
  'from django.contrib.auth.decorators import login_required, permission_required',
  'from django.http import JsonResponse',
  '',
  '@login_required',
  'def dashboard(request):',
  '    return JsonResponse({})',
  '',
  'def public_page(request):',
  '    return JsonResponse({})',
  '',
  "@permission_required('app.change_thing', raise_exception=True)",
  'def edit_thing(request):',
  '    return JsonResponse({})'
);

test('Django: path() routes are inventoried and judged by their view decorators', async () => {
  const r = await scan({
    'app/views.py': VIEWS,
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      '',
      'urlpatterns = [',
      "    path('dashboard/', views.dashboard),",
      "    path('public/', views.public_page),",
      "    path('things/<int:pk>/edit/', views.edit_thing),",
      ']'
    )
  });
  assert.equal(route(r, '/dashboard/')?.auth, 'protected');
  assert.equal(route(r, '/dashboard/')?.framework, 'Django');
  assert.match(route(r, '/dashboard/')?.evidence, /login_required/);
  assert.equal(route(r, '/public/')?.auth, 'unprotected');
  assert.equal(route(r, '/things/<int:pk>/edit/')?.auth, 'protected');
});

test('Django: re_path() and include() prefixes join, included confs are not double counted', async () => {
  const r = await scan({
    'app/views.py': VIEWS,
    'app/urls.py': L(
      'from django.urls import path, re_path',
      'from . import views',
      '',
      'urlpatterns = [',
      "    path('dashboard/', views.dashboard),",
      "    re_path(r'^things/(?P<pk>[0-9]+)/$', views.public_page),",
      ']'
    ),
    'project/urls.py': L(
      'from django.urls import path, include',
      '',
      'urlpatterns = [',
      "    path('app/', include('app.urls')),",
      ']'
    )
  });
  assert.equal(route(r, '/app/dashboard/')?.auth, 'protected');
  assert.equal(route(r, '/app/things/<pk>/')?.auth, 'unprotected');
  assert.equal(route(r, '/dashboard/'), undefined);
  assert.equal(r.routes.filter(x => x.framework === 'Django').length, 2);
});

test('Django: inline include() lists and direct view imports resolve', async () => {
  const r = await scan({
    'app/views.py': VIEWS,
    'project/urls.py': L(
      'from django.urls import path, include',
      'from app.views import dashboard, public_page',
      '',
      'urlpatterns = [',
      "    path('one/', dashboard),",
      "    path('two/', include([path('inner/', public_page)])),",
      ']'
    )
  });
  assert.equal(route(r, '/one/')?.auth, 'protected');
  assert.equal(route(r, '/two/inner/')?.auth, 'unprotected');
});

test('Django: an aliased guard import and a wrapper in the URL conf protect; csrf_exempt does not', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.contrib.auth.decorators import login_required as require_login',
      'from django.views.decorators.csrf import csrf_exempt',
      '',
      '@require_login',
      'def account(request):',
      '    pass',
      '',
      '@csrf_exempt',
      'def webhook(request):',
      '    pass',
      '',
      'def plain(request):',
      '    pass'
    ),
    'app/urls.py': L(
      'from django.contrib.auth.decorators import login_required',
      'from django.urls import path',
      'from . import views',
      '',
      'urlpatterns = [',
      "    path('account/', views.account),",
      "    path('webhook/', views.webhook),",
      "    path('wrapped/', login_required(views.plain)),",
      ']'
    )
  });
  assert.equal(route(r, '/account/')?.auth, 'protected');
  assert.equal(route(r, '/webhook/')?.auth, 'unprotected');
  assert.equal(route(r, '/wrapped/')?.auth, 'protected');
});

test('Django: a guard named in a comment or string does not protect', async () => {
  const r = await scan({
    'app/views.py': L(
      '# @login_required',
      'def dashboard(request):',
      '    """login_required would go here."""',
      '    pass'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      "urlpatterns = [path('dashboard/', views.dashboard)]"
    )
  });
  assert.equal(route(r, '/dashboard/')?.auth, 'unprotected');
});

test('Django: an in-view request.user check protects, a positive branch does not', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.shortcuts import redirect',
      '',
      'def account(request):',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return render_account(request)',
      '',
      'def home(request):',
      '    if request.user.is_authenticated:',
      '        return personalised(request)',
      '    return public_home(request)'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('account/', views.account),",
      "    path('home/', views.home),",
      ']'
    )
  });
  assert.equal(route(r, '/account/')?.auth, 'protected');
  assert.equal(route(r, '/home/')?.auth, 'unprotected');
});

test('Django: class-based view mixins protect only in an order where dispatch runs', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin',
      'from django.views.generic import TemplateView, UpdateView',
      '',
      'class DashboardView(LoginRequiredMixin, TemplateView):',
      "    template_name = 'dashboard.html'",
      '',
      'class BypassedView(TemplateView, LoginRequiredMixin):',
      "    template_name = 'dashboard.html'",
      '',
      'class EditView(PermissionRequiredMixin, UpdateView):',
      "    permission_required = 'app.change_thing'",
      '',
      'class NoPermissionView(PermissionRequiredMixin, UpdateView):',
      '    pass',
      '',
      'class PlainView(TemplateView):',
      "    template_name = 'plain.html'",
      '',
      'class OverrideView(LoginRequiredMixin, TemplateView):',
      '    def dispatch(self, request, *args, **kwargs):',
      '        return self.get(request, *args, **kwargs)',
      '',
      'class SuperView(LoginRequiredMixin, TemplateView):',
      '    def dispatch(self, request, *args, **kwargs):',
      '        return super().dispatch(request, *args, **kwargs)'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('dashboard/', views.DashboardView.as_view()),",
      "    path('bypassed/', views.BypassedView.as_view()),",
      "    path('edit/', views.EditView.as_view()),",
      "    path('no-permission/', views.NoPermissionView.as_view()),",
      "    path('plain/', views.PlainView.as_view()),",
      "    path('override/', views.OverrideView.as_view()),",
      "    path('super/', views.SuperView.as_view()),",
      ']'
    )
  });
  assert.equal(route(r, '/dashboard/')?.auth, 'protected');
  assert.equal(route(r, '/bypassed/')?.auth, 'unprotected');
  assert.equal(route(r, '/edit/')?.auth, 'protected');
  assert.equal(route(r, '/no-permission/')?.auth, 'unknown');
  assert.equal(route(r, '/plain/')?.auth, 'unprotected');
  // A dispatch() that never calls super().dispatch() bypasses the mixin check.
  assert.equal(route(r, '/override/')?.auth, 'unknown');
  assert.equal(route(r, '/super/')?.auth, 'protected');
});

test('Django: @method_decorator on dispatch and an inherited mixin protect', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.contrib.auth.decorators import login_required',
      'from django.contrib.auth.mixins import LoginRequiredMixin',
      'from django.utils.decorators import method_decorator',
      'from django.views.generic import TemplateView',
      '',
      "@method_decorator(login_required, name='dispatch')",
      'class GuardedView(TemplateView):',
      '    pass',
      '',
      'class BaseView(LoginRequiredMixin, TemplateView):',
      '    pass',
      '',
      'class ChildView(BaseView):',
      '    pass'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('guarded/', views.GuardedView.as_view()),",
      "    path('child/', views.ChildView.as_view()),",
      ']'
    )
  });
  assert.equal(route(r, '/guarded/')?.auth, 'protected');
  assert.equal(route(r, '/child/')?.auth, 'protected');
});

const DRF_VIEWS = L(
  'from rest_framework.permissions import AllowAny, IsAuthenticated',
  'from rest_framework.views import APIView',
  '',
  'class AccountView(APIView):',
  '    permission_classes = [IsAuthenticated]',
  '    def get(self, request):',
  '        pass',
  '',
  'class OpenView(APIView):',
  '    permission_classes = [AllowAny]',
  '    def post(self, request):',
  '        pass',
  '',
  'class EmptyView(APIView):',
  '    permission_classes = []',
  '    def post(self, request):',
  '        pass',
  '',
  'class CustomView(APIView):',
  '    permission_classes = [HasValidSubscription]',
  '    def get(self, request):',
  '        pass',
  '',
  'class DefaultView(APIView):',
  '    def get(self, request):',
  '        pass'
);
const DRF_URLS = L(
  'from django.urls import path',
  'from . import views',
  'urlpatterns = [',
  "    path('account/', views.AccountView.as_view()),",
  "    path('open/', views.OpenView.as_view()),",
  "    path('empty/', views.EmptyView.as_view()),",
  "    path('custom/', views.CustomView.as_view()),",
  "    path('default/', views.DefaultView.as_view()),",
  ']'
);

test('DRF: permission_classes on the class decides, custom classes are unknown', async () => {
  const r = await scan({ 'api/views.py': DRF_VIEWS, 'api/urls.py': DRF_URLS });
  assert.equal(route(r, '/account/', 'GET')?.auth, 'protected');
  assert.equal(route(r, '/open/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/empty/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/custom/', 'GET')?.auth, 'unknown');
  // No settings in the project: the default cannot be shown, so unknown.
  assert.equal(route(r, '/default/', 'GET')?.auth, 'unknown');
  assert.ok(count(r, 'AUTH-002') >= 2);
});

test('DRF: DEFAULT_PERMISSION_CLASSES in settings covers views without permission_classes', async () => {
  const settings = (perm) => L(
    'REST_FRAMEWORK = {',
    `    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.${perm}'],`,
    '}'
  );
  const guarded = await scan({
    'api/views.py': DRF_VIEWS, 'api/urls.py': DRF_URLS, 'project/settings.py': settings('IsAuthenticated')
  });
  assert.equal(route(guarded, '/default/', 'GET')?.auth, 'protected');
  // An explicit AllowAny on the class still wins over the settings default.
  assert.equal(route(guarded, '/open/', 'POST')?.auth, 'unprotected');

  const open = await scan({
    'api/views.py': DRF_VIEWS, 'api/urls.py': DRF_URLS, 'project/settings.py': settings('AllowAny')
  });
  assert.equal(route(open, '/default/', 'GET')?.auth, 'unprotected');
});

test('DRF: @api_view with @permission_classes, and IsAuthenticatedOrReadOnly by method', async () => {
  const r = await scan({
    'api/views.py': L(
      'from rest_framework.decorators import api_view, permission_classes',
      'from rest_framework.permissions import AllowAny, IsAuthenticated, IsAuthenticatedOrReadOnly',
      'from rest_framework.views import APIView',
      '',
      "@api_view(['POST'])",
      '@permission_classes([IsAuthenticated])',
      'def create_thing(request):',
      '    pass',
      '',
      "@api_view(['POST'])",
      '@permission_classes([AllowAny])',
      'def open_thing(request):',
      '    pass',
      '',
      'class ReadOnlyView(APIView):',
      '    permission_classes = [IsAuthenticatedOrReadOnly]',
      '    def get(self, request):',
      '        pass',
      '    def post(self, request):',
      '        pass'
    ),
    'api/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('create/', views.create_thing),",
      "    path('open/', views.open_thing),",
      "    path('things/', views.ReadOnlyView.as_view()),",
      ']'
    )
  });
  assert.equal(route(r, '/create/', 'POST')?.auth, 'protected');
  assert.equal(route(r, '/open/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/things/', 'GET')?.auth, 'unknown');
  assert.equal(route(r, '/things/', 'POST')?.auth, 'protected');
});

test('Django: unresolved views, missing includes and router.urls are unknown, never protected', async () => {
  const r = await scan({
    'project/urls.py': L(
      'from django.urls import path, include',
      'from rest_framework.routers import DefaultRouter',
      'from . import views',
      '',
      'router = DefaultRouter()',
      '',
      'urlpatterns = [',
      "    path('missing-view/', views.not_defined),",
      "    path('gone/', include('nope.urls')),",
      "    path('api/', include(router.urls)),",
      ']'
    ),
    'project/views.py': L('def home(request):', '    pass')
  });
  assert.equal(route(r, '/missing-view/')?.auth, 'unknown');
  assert.equal(route(r, '/gone/')?.auth, 'unknown');
  assert.equal(route(r, '/api/')?.auth, 'unknown');
});

test('Django: admin.site.urls is protected and a bare generic view is not', async () => {
  const r = await scan({
    'project/urls.py': L(
      'from django.contrib import admin',
      'from django.urls import path',
      'from django.views.generic import RedirectView',
      '',
      'urlpatterns = [',
      "    path('admin/', admin.site.urls),",
      "    path('old/', RedirectView.as_view(url='/new/')),",
      ']'
    )
  });
  assert.equal(route(r, '/admin/')?.auth, 'protected');
  assert.equal(route(r, '/old/')?.auth, 'unprotected');
  assert.equal(count(r, 'AUTH-001'), 0);
});

test('Django: LoginRequiredMiddleware protects unless the view opts out', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.contrib.auth.decorators import login_not_required',
      '',
      'def dashboard(request):',
      '    pass',
      '',
      '@login_not_required',
      'def landing(request):',
      '    pass'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('dashboard/', views.dashboard),",
      "    path('landing/', views.landing),",
      ']'
    ),
    'project/settings.py': L(
      'MIDDLEWARE = [',
      "    'django.contrib.sessions.middleware.SessionMiddleware',",
      "    'django.contrib.auth.middleware.AuthenticationMiddleware',",
      "    'django.contrib.auth.middleware.LoginRequiredMiddleware',",
      ']'
    )
  });
  assert.equal(route(r, '/dashboard/')?.auth, 'protected');
  assert.equal(route(r, '/landing/')?.auth, 'unprotected');
});

test('Django: findings fire for admin and mutating unprotected routes, unknown at low confidence', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.views.decorators.http import require_POST',
      '',
      'def admin_stats(request):',
      '    pass',
      '',
      '@require_POST',
      'def delete_thing(request):',
      '    pass'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('admin/stats/', views.admin_stats),",
      "    path('things/delete/', views.delete_thing),",
      "    path('admin/mystery/', views.not_defined),",
      ']'
    )
  });
  assert.equal(route(r, '/things/delete/', 'POST')?.auth, 'unprotected');
  assert.equal(count(r, 'AUTH-001'), 2);
  assert.equal(count(r, 'AUTH-002'), 1);
  const mystery = r.findings.find(f => f.ruleId === 'AUTH-001' && /mystery/.test(f.title));
  assert.equal(mystery?.confidence, 'LOW');
});
