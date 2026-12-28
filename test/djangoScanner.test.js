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

test('DRF: inherited permission_classes wins over the settings default, get_permissions is unknown', async () => {
  const r = await scan({
    'api/views.py': L(
      'from rest_framework.permissions import AllowAny, IsAuthenticated',
      'from rest_framework.views import APIView',
      '',
      'class BaseAllowView(APIView):',
      '    permission_classes = [AllowAny]',
      '',
      'class InheritedAllowView(BaseAllowView):',
      '    def post(self, request):',
      '        pass',
      '',
      'class BaseEmptyView(APIView):',
      '    permission_classes = []',
      '',
      'class InheritedEmptyView(BaseEmptyView):',
      '    def post(self, request):',
      '        pass',
      '',
      'class PlainBase:',
      '    permission_classes = [AllowAny]',
      '',
      'class MixedBaseView(PlainBase, APIView):',
      '    def post(self, request):',
      '        pass',
      '',
      'class BaseAuthView(APIView):',
      '    permission_classes = [IsAuthenticated]',
      '',
      'class InheritedAuthView(BaseAuthView):',
      '    def get(self, request):',
      '        pass',
      '',
      'class OverrideView(APIView):',
      '    permission_classes = [IsAuthenticated]',
      '    def get_permissions(self):',
      "        if self.request.method == 'GET':",
      '            return [AllowAny()]',
      '        return super().get_permissions()',
      '    def get(self, request):',
      '        pass',
      '',
      'class BaseOverrideView(APIView):',
      '    def get_permissions(self):',
      '        return [AllowAny()]',
      '',
      'class ChildOfOverrideView(BaseOverrideView):',
      '    permission_classes = [IsAuthenticated]',
      '    def get(self, request):',
      '        pass'
    ),
    'api/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('inherited-allow/', views.InheritedAllowView.as_view()),",
      "    path('inherited-empty/', views.InheritedEmptyView.as_view()),",
      "    path('mixed-base/', views.MixedBaseView.as_view()),",
      "    path('inherited-auth/', views.InheritedAuthView.as_view()),",
      "    path('override/', views.OverrideView.as_view()),",
      "    path('child-override/', views.ChildOfOverrideView.as_view()),",
      ']'
    ),
    'project/settings.py': L(
      'REST_FRAMEWORK = {',
      "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],",
      '}'
    )
  });
  // An inherited AllowAny / [] is the view's permission_classes: the settings
  // default must not override it back to protected.
  assert.equal(route(r, '/inherited-allow/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/inherited-empty/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/mixed-base/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/inherited-auth/', 'GET')?.auth, 'protected');
  // A get_permissions() override decides at runtime: unknown, never protected.
  assert.equal(route(r, '/override/', 'GET')?.auth, 'unknown');
  assert.equal(route(r, '/child-override/', 'GET')?.auth, 'unknown');
});

test('DRF: a local variable named permission_classes is not a class attribute', async () => {
  const r = await scan({
    'api/views.py': L(
      'from rest_framework.permissions import IsAuthenticated',
      'from rest_framework.views import APIView',
      '',
      'class LocalVarView(APIView):',
      '    def post(self, request):',
      '        permission_classes = [IsAuthenticated]',
      '        return self.create(request)',
      '',
      'class ClassAttrView(APIView):',
      '    permission_classes = [IsAuthenticated]',
      '    def post(self, request):',
      '        pass'
    ),
    'api/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('local-var/', views.LocalVarView.as_view()),",
      "    path('class-attr/', views.ClassAttrView.as_view()),",
      ']'
    )
  });
  // No settings default to fall back on: the local variable guards nothing.
  assert.equal(route(r, '/local-var/', 'POST')?.auth, 'unknown');
  assert.equal(route(r, '/class-attr/', 'POST')?.auth, 'protected');
});

test('Django: LoginRequiredMiddleware does not protect DRF views or unresolved views', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.contrib.auth.decorators import login_not_required',
      'from django.utils.decorators import method_decorator',
      'from django.views.generic import TemplateView',
      'from rest_framework.decorators import api_view, permission_classes',
      'from rest_framework.permissions import AllowAny',
      'from rest_framework.views import APIView',
      '',
      'def dashboard(request):',
      '    pass',
      '',
      'class OpenApiView(APIView):',
      '    permission_classes = [AllowAny]',
      '    def post(self, request):',
      '        pass',
      '',
      'class DefaultApiView(APIView):',
      '    def post(self, request):',
      '        pass',
      '',
      "@api_view(['POST'])",
      '@permission_classes([AllowAny])',
      'def open_api(request):',
      '    pass',
      '',
      "@method_decorator(login_not_required, name='dispatch')",
      'class LandingView(TemplateView):',
      '    pass',
      '',
      '@method_decorator(login_not_required)',
      'class AboutView(TemplateView):',
      '    pass',
      '',
      'class ChildLandingView(LandingView):',
      '    pass'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('dashboard/', views.dashboard),",
      "    path('open-api/', views.OpenApiView.as_view()),",
      "    path('default-api/', views.DefaultApiView.as_view()),",
      "    path('open-fn/', views.open_api),",
      "    path('landing/', views.LandingView.as_view()),",
      "    path('about/', views.AboutView.as_view()),",
      "    path('child-landing/', views.ChildLandingView.as_view()),",
      "    path('missing/', views.not_defined),",
      ']'
    ),
    'project/settings.py': L(
      'MIDDLEWARE = [',
      "    'django.contrib.auth.middleware.AuthenticationMiddleware',",
      "    'django.contrib.auth.middleware.LoginRequiredMiddleware',",
      ']',
      'REST_FRAMEWORK = {',
      "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.AllowAny'],",
      '}'
    )
  });
  assert.equal(route(r, '/dashboard/')?.auth, 'protected');
  // DRF sets login_required = False on APIViews, so the middleware skips them.
  assert.equal(route(r, '/open-api/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/default-api/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/open-fn/', 'POST')?.auth, 'unprotected');
  // @method_decorator(login_not_required, ...) is the class-based opt-out.
  assert.equal(route(r, '/landing/')?.auth, 'unprotected');
  assert.equal(route(r, '/about/')?.auth, 'unprotected');
  assert.equal(route(r, '/child-landing/')?.auth, 'unprotected');
  // A view that cannot be found stays unknown; the middleware cannot be shown
  // to guard a view we cannot see (it may opt out or be a DRF view).
  assert.equal(route(r, '/missing/')?.auth, 'unknown');
});

test('Django: only a pure top-level rejecting request.user check protects', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.conf import settings',
      'from django.http import HttpResponse, HttpResponseForbidden, JsonResponse',
      'from django.shortcuts import redirect',
      '',
      'def strict_only(request):',
      '    if not request.user.is_authenticated and settings.STRICT:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def positive_branch(request):',
      '    if request.user.is_authenticated and not request.GET:',
      '        return JsonResponse(personal_items(request))',
      '    return JsonResponse(public_items())',
      '',
      'def branch_check(request):',
      "    if request.method == 'GET':",
      '        if not request.user.is_authenticated:',
      '            return JsonResponse({}, status=403)',
      '        return JsonResponse(private_items())',
      '    Post.objects.create(title=request.POST)',
      '    return JsonResponse({})',
      '',
      'def write_first(request):',
      '    Post.objects.create(title=request.POST)',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def assigned_write_first(request):',
      '    post = Post.objects.create(title=request.POST)',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def data_response(request):',
      '    if not request.user.is_authenticated:',
      "        return JsonResponse({'items': public_items()})",
      '    return JsonResponse(private_items())',
      '',
      'def plain_http_data(request):',
      '    if not request.user.is_authenticated:',
      '        return HttpResponse(public_page())',
      '    return HttpResponse(private_page())',
      '',
      'def return_first(request):',
      "    if request.GET.get('preview'):",
      '        return JsonResponse(public_items())',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def anonymous_403(request):',
      '    if request.user.is_anonymous:',
      "        return JsonResponse({'detail': 'login required'}, status=403)",
      '    return JsonResponse(private_items())',
      '',
      'def staff_only(request):',
      '    if not request.user.is_staff:',
      '        return HttpResponseForbidden()',
      '    return JsonResponse(private_items())',
      '',
      'def perm_only(request):',
      "    if not request.user.has_perm('app.change_thing'):",
      "        return redirect('login')",
      '    return JsonResponse(private_items())'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('strict-only/', views.strict_only),",
      "    path('positive-branch/', views.positive_branch),",
      "    path('branch-check/', views.branch_check),",
      "    path('write-first/', views.write_first),",
      "    path('assigned-write-first/', views.assigned_write_first),",
      "    path('data-response/', views.data_response),",
      "    path('plain-http-data/', views.plain_http_data),",
      "    path('return-first/', views.return_first),",
      "    path('anonymous-403/', views.anonymous_403),",
      "    path('staff-only/', views.staff_only),",
      "    path('perm-only/', views.perm_only),",
      ']'
    )
  });
  // Conditional, positive, nested, late and non-rejecting checks do not guard.
  assert.equal(route(r, '/strict-only/')?.auth, 'unprotected');
  assert.equal(route(r, '/positive-branch/')?.auth, 'unprotected');
  assert.equal(route(r, '/branch-check/')?.auth, 'unprotected');
  assert.equal(route(r, '/write-first/')?.auth, 'unprotected');
  assert.equal(route(r, '/assigned-write-first/')?.auth, 'unprotected');
  assert.equal(route(r, '/data-response/')?.auth, 'unprotected');
  assert.equal(route(r, '/plain-http-data/')?.auth, 'unprotected');
  assert.equal(route(r, '/return-first/')?.auth, 'unprotected');
  // A pure check that actually turns anonymous callers away still protects.
  assert.equal(route(r, '/anonymous-403/')?.auth, 'protected');
  assert.equal(route(r, '/staff-only/')?.auth, 'protected');
  assert.equal(route(r, '/perm-only/')?.auth, 'protected');
});

test('Django: an unrecognised decorator or mixin is unknown, not unprotected', async () => {
  const r = await scan({
    'app/decorators.py': L(
      'from functools import wraps',
      'from django.http import JsonResponse',
      '',
      'def authorize(view):',
      '    @wraps(view)',
      '    def wrapper(request, *args, **kwargs):',
      "        if not request.headers.get('X-API-Key'):",
      "            return JsonResponse({'detail': 'unauthorized'}, status=401)",
      '        return view(request, *args, **kwargs)',
      '    return wrapper'
    ),
    'app/mixins.py': L(
      'from django.http import HttpResponseForbidden',
      '',
      'class PermissionCheckMixin:',
      '    def dispatch(self, request, *args, **kwargs):',
      '        if not self.has_object_permission(request):',
      '            return HttpResponseForbidden()',
      '        return super().dispatch(request, *args, **kwargs)',
      '',
      'class ObjectPermissionRequiredMixin(PermissionCheckMixin):',
      '    def has_object_permission(self, request):',
      '        return request.user.is_authenticated'
    ),
    'app/views.py': L(
      'from django.views.decorators.cache import never_cache',
      'from django.views.decorators.csrf import csrf_exempt',
      'from django.views.decorators.http import require_POST',
      'from django.views.generic import TemplateView, View',
      'from rest_framework.permissions import AllowAny',
      'from rest_framework.views import APIView',
      'from .decorators import authorize',
      'from .mixins import ObjectPermissionRequiredMixin',
      '',
      '@authorize',
      'def api_keys(request):',
      '    pass',
      '',
      '@csrf_exempt',
      '@never_cache',
      '@require_POST',
      'def webhook(request):',
      '    pass',
      '',
      'class ThingView(ObjectPermissionRequiredMixin, View):',
      '    def post(self, request):',
      '        pass',
      '',
      'class PlainView(TemplateView):',
      '    pass',
      '',
      'class ChildPlainView(PlainView):',
      '    pass',
      '',
      '@authorize',
      'class OpenApiView(APIView):',
      '    permission_classes = [AllowAny]',
      '    def post(self, request):',
      '        pass',
      '',
      'class HandlerView(View):',
      '    @authorize',
      '    def post(self, request):',
      '        pass'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('api-keys/', views.api_keys),",
      "    path('webhook/', views.webhook),",
      "    path('things/', views.ThingView.as_view()),",
      "    path('plain/', views.PlainView.as_view()),",
      "    path('child-plain/', views.ChildPlainView.as_view()),",
      "    path('open-api/', views.OpenApiView.as_view()),",
      "    path('handler/', views.HandlerView.as_view()),",
      ']'
    )
  });
  // A guard the scanner does not recognise may well guard: unknown, and no
  // HIGH finding for the POST route behind the project mixin.
  assert.equal(route(r, '/api-keys/')?.auth, 'unknown');
  assert.equal(route(r, '/things/', 'POST')?.auth, 'unknown');
  assert.equal(route(r, '/handler/', 'POST')?.auth, 'unknown');
  // Known-harmless decorators and a plain generic view stay unprotected.
  assert.equal(route(r, '/webhook/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/plain/')?.auth, 'unprotected');
  assert.equal(route(r, '/child-plain/')?.auth, 'unprotected');
  // An explicit AllowAny is a settled verdict even behind an unknown decorator.
  assert.equal(route(r, '/open-api/', 'POST')?.auth, 'unprotected');
});

test('Django: a body check whose branch only sometimes rejects, or writes first, does not protect', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.conf import settings',
      'from django.http import JsonResponse',
      'from django.shortcuts import redirect',
      '',
      'def sometimes(request):',
      '    if not request.user.is_authenticated:',
      '        if settings.STRICT:',
      "            return redirect('login')",
      '    Post.objects.create(title=request.POST)',
      '    return JsonResponse({})',
      '',
      'def branch_writes(request):',
      '    if not request.user.is_authenticated:',
      '        Post.objects.create(title=request.POST)',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def early_return(request):',
      "    if request.GET.get('p'): return JsonResponse(secret())",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def clean_check(request):',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    Post.objects.create(title=request.POST)',
      '    return JsonResponse({})'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('sometimes/', views.sometimes),",
      "    path('branch-writes/', views.branch_writes),",
      "    path('early-return/', views.early_return),",
      "    path('clean/', views.clean_check),",
      ']'
    )
  });
  assert.equal(route(r, '/sometimes/')?.auth, 'unprotected');
  assert.equal(route(r, '/branch-writes/')?.auth, 'unprotected');
  assert.equal(route(r, '/early-return/')?.auth, 'unprotected');
  assert.equal(route(r, '/clean/')?.auth, 'protected');
});

test('Django: URL conf wrappers read the user_passes_test lambda and local shadows', async () => {
  const r = await scan({
    'app/views.py': L(
      'def plain(request):',
      '    pass',
      '',
      'def login_required(view):',
      '    return view'
    ),
    'app/urls.py': L(
      'from django.contrib.auth.decorators import login_required, user_passes_test',
      'from django.urls import path',
      'from . import views',
      'from .views import login_required as local_login_required',
      '',
      'urlpatterns = [',
      "    path('always/', user_passes_test(lambda u: True)(views.plain)),",
      "    path('staff/', user_passes_test(lambda u: u.is_staff)(views.plain)),",
      "    path('local/', local_login_required(views.plain)),",
      "    path('real/', login_required(views.plain)),",
      ']'
    )
  });
  assert.equal(route(r, '/always/')?.auth, 'unprotected');
  assert.equal(route(r, '/staff/')?.auth, 'protected');
  // The project's own login_required is not Django's guard.
  assert.notEqual(route(r, '/local/')?.auth, 'protected');
  assert.equal(route(r, '/real/')?.auth, 'protected');
});

test('DRF: last permission_classes wins, project permission classes and overrides are unknown', async () => {
  const r = await scan({
    'api/permissions.py': L(
      'class IsAuthenticated:',
      '    def has_permission(self, request, view):',
      '        return True'
    ),
    'api/views.py': L(
      'from rest_framework.permissions import AllowAny, IsAuthenticated',
      'from rest_framework.views import APIView',
      'from .permissions import IsAuthenticated as ProjectIsAuthenticated',
      '',
      'class TwiceView(APIView):',
      '    permission_classes = [IsAuthenticated]',
      '    permission_classes = [AllowAny]',
      '    def post(self, request):',
      '        pass',
      '',
      'class TwiceSafeView(APIView):',
      '    permission_classes = [AllowAny]',
      '    permission_classes = [IsAuthenticated]',
      '    def post(self, request):',
      '        pass',
      '',
      'class ProjectPermView(APIView):',
      '    permission_classes = [ProjectIsAuthenticated]',
      '    def post(self, request):',
      '        pass',
      '',
      'class CheckOverrideView(APIView):',
      '    permission_classes = [IsAuthenticated]',
      '    def check_permissions(self, request):',
      '        return None',
      '    def post(self, request):',
      '        pass',
      '',
      'class KwargsView(APIView):',
      '    permission_classes = [IsAuthenticated]',
      '    def post(self, request):',
      '        pass'
    ),
    'api/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('twice/', views.TwiceView.as_view()),",
      "    path('twice-safe/', views.TwiceSafeView.as_view()),",
      "    path('project-perm/', views.ProjectPermView.as_view()),",
      "    path('check-override/', views.CheckOverrideView.as_view()),",
      "    path('kwargs/', views.KwargsView.as_view(permission_classes=[AllowAny])),",
      ']'
    )
  });
  assert.equal(route(r, '/twice/', 'POST')?.auth, 'unprotected');
  assert.equal(route(r, '/twice-safe/', 'POST')?.auth, 'protected');
  assert.equal(route(r, '/project-perm/', 'POST')?.auth, 'unknown');
  assert.equal(route(r, '/check-override/', 'POST')?.auth, 'unknown');
  assert.equal(route(r, '/kwargs/', 'POST')?.auth, 'unknown');
});

test('Django: a message or a log line before the redirect does not undo the check', async () => {
  const views = {
    message: ["messages.error(request, 'Please log in')", "return redirect('login')"],
    message_lines: ['messages.add_message(', '    request, messages.ERROR,', "    _('Please log in')", ')', "return redirect('login')"],
    log: ["logger.warning('anonymous: %s', request.path)", 'raise PermissionDenied'],
    data: ["data = {'error': 'login required'}", '', 'return JsonResponse(data, status=401)'],
    next_url: ["request.session['next'] = request.get_full_path()", "url = '{}?next={}'.format(reverse('login'), quote(request.path))", 'return redirect(url)'],
    write_first: ["messages.error(request, 'x')", 'Post.objects.create(title=1)', "return redirect('login')"],
    helper_first: ['publish_post(request)', "return redirect('login')"],
    helper_in_message: ['messages.error(request, publish_post(request))', "return redirect('login')"],
    sometimes: ["messages.error(request, 'x')", 'if settings.STRICT:', "    return redirect('login')"],
    message_only: ["messages.error(request, 'x')"],
    data_out: ["messages.error(request, 'x')", 'return JsonResponse(private_items())'],
    same_line: ["messages.error(request, 'x'); return JsonResponse(private_items())", "return redirect('login')"]
  };
  const names = Object.keys(views);
  const r = await scan({
    'app/views.py': names.map(n => L(
      `def ${n}(request):`,
      '    if not request.user.is_authenticated:',
      ...views[n].map(l => (l ? `        ${l}` : '')),
      '    Post.objects.create(title=request.POST)',
      '    return JsonResponse({})',
      ''
    )).join('\n'),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      ...names.map(n => `    path('${n}/', views.${n}),`),
      ']'
    )
  });
  for (const n of ['message', 'message_lines', 'log', 'data', 'next_url']) {
    assert.equal(route(r, `/${n}/`)?.auth, 'protected', n);
  }
  for (const n of ['write_first', 'helper_first', 'helper_in_message', 'sometimes', 'message_only', 'data_out', 'same_line']) {
    assert.equal(route(r, `/${n}/`)?.auth, 'unprotected', n);
  }
});

const orderDetail = (...body) => ({
  'manage.py': '',
  'app/urls.py': L(
    'from django.urls import path',
    'from . import views',
    "urlpatterns = [path('orders/<int:pk>/', views.OrderDetail.as_view())]"
  ),
  'app/views.py': L(
    'from django.shortcuts import get_object_or_404',
    'from rest_framework.exceptions import PermissionDenied',
    'from rest_framework.permissions import BasePermission, IsAuthenticated',
    'from rest_framework.response import Response',
    'from rest_framework.views import APIView',
    'from .models import Order',
    '',
    'class IsOwner(BasePermission):',
    '    def has_object_permission(self, request, view, obj):',
    '        return obj.owner == request.user',
    '',
    'class OrderDetail(APIView):',
    '    permission_classes = [IsAuthenticated, IsOwner]',
    '',
    '    def get(self, request, pk):',
    ...body.map(l => '        ' + l),
    "        return Response({'id': order.id})"
  )
});

test('AUTH-003 fires for an unscoped object lookup in a DRF view', async () => {
  for (const lookup of [
    'Order.objects.get(pk=pk)',
    'get_object_or_404(Order, pk=pk)',
    'get_object_or_404(Order.objects.all(), pk=pk)'
  ]) {
    const r = await scan(orderDetail(`order = ${lookup}`));
    assert.equal(count(r, 'AUTH-003'), 1, lookup);
  }
});

test('AUTH-003 does not fire when the owner is in the query', async () => {
  for (const lookup of [
    'Order.objects.get(pk=pk, owner=request.user)',
    'get_object_or_404(Order, pk=pk, owner=request.user)',
    'get_object_or_404(Order.objects.filter(owner=request.user), pk=pk)'
  ]) {
    const r = await scan(orderDetail(`order = ${lookup}`));
    assert.equal(count(r, 'AUTH-003'), 0, lookup);
  }
});

test('AUTH-003 does not fire when the owner is checked after the lookup', async () => {
  for (const lookup of ['Order.objects.get(pk=pk)', 'get_object_or_404(Order, pk=pk)']) {
    for (const check of [
    ['self.check_object_permissions(request, order)'],
    ['if order.owner != request.user:', '    raise PermissionDenied'],
    ['if request.user != order.owner: raise PermissionDenied']
  ]) {
      const r = await scan(orderDetail(`order = ${lookup}`, ...check));
      assert.equal(count(r, 'AUTH-003'), 0, `${lookup} then ${check[0]}`);
    }
  }
});

test('Django: get_object_or_404 scoped by user= or created_by=, or via self.queryset, does not raise AUTH-003', async () => {
  for (const scope of ['user=request.user', 'created_by=request.user']) {
    const r = await scan(orderDetail(`order = get_object_or_404(Order, pk=pk, ${scope})`));
    assert.equal(count(r, 'AUTH-003'), 0, scope);
  }
  const r = await scan(orderDetail('order = get_object_or_404(self.queryset, pk=pk)'));
  assert.equal(count(r, 'AUTH-003'), 0);
});

test('AUTH-003 still fires when the owner guard does not reject', async () => {
  for (const check of [
    ['if order.owner != request.user:', "    logger.warning('x')"],
    ['if order.owner != request.user and settings.STRICT:', '    raise PermissionDenied'],
    ['if settings.STRICT and order.owner != request.user:', '    raise PermissionDenied'],
    ['if (order.owner != request.user or order.locked) and settings.STRICT:', '    raise PermissionDenied'],
    ['if order.owner != request.user:', '    if settings.STRICT:', '        raise PermissionDenied']
  ]) {
    const r = await scan(orderDetail('order = Order.objects.get(pk=pk)', ...check));
    assert.equal(count(r, 'AUTH-003'), 1, check.join(' '));
  }
});

test('AUTH-003 does not fire for a nested owner or a staff/superuser exception', async () => {
  for (const check of [
    ['if order.shop.owner != request.user: raise PermissionDenied'],
    ['if order.shop.owner != request.user:', '    raise PermissionDenied'],
    ['if order.owner != request.user and not request.user.is_staff:', '    raise PermissionDenied'],
    ['if order.owner != request.user and not request.user.is_superuser: raise PermissionDenied'],
    ['if order.owner != request.user:', "    logger.warning('x')", '    raise PermissionDenied'],
    ['if not request.user.is_staff and order.owner != request.user:', '    raise PermissionDenied'],
    ['if not order.active or order.owner != request.user:', '    raise PermissionDenied'],
    ['if order.owner != request.user:', '    raise PermissionDenied(', "        'no'", '    )']
  ]) {
    const r = await scan(orderDetail('order = Order.objects.get(pk=pk)', ...check));
    assert.equal(count(r, 'AUTH-003'), 0, check.join(' '));
  }
});

const dispatchView = (...body) => ({
  'manage.py': '',
  'app/urls.py': L(
    'from django.urls import path',
    'from . import views',
    "urlpatterns = [path('orders/', views.OrderCreate.as_view())]"
  ),
  'app/views.py': L(
    'from django.contrib.auth.mixins import LoginRequiredMixin',
    'from django.http import HttpResponse',
    'from django.views import View',
    'from .models import Order',
    '',
    'class OrderCreate(LoginRequiredMixin, View):',
    '    def dispatch(self, request, *args, **kwargs):',
    ...body.map(l => '        ' + l),
    '',
    '    def post(self, request):',
    "        return HttpResponse('ok')"
  )
});

test('Django: a write in dispatch() before super().dispatch() is not protected', async () => {
  const r = await scan(dispatchView(
    "Order.objects.create(note='draft')",
    'return super().dispatch(request, *args, **kwargs)'
  ));
  assert.notEqual(route(r, '/orders/', 'POST').auth, 'protected');
});

test('Django: harmless work in dispatch() before super().dispatch() stays protected', async () => {
  for (const first of ['self.started = time.monotonic()', "logger.info('orders')"]) {
    const r = await scan(dispatchView(first, 'return super().dispatch(request, *args, **kwargs)'));
    assert.equal(route(r, '/orders/', 'POST').auth, 'protected', first);
  }
});

test('Django: a write in dispatch() after an auth check stays protected', async () => {
  const r = await scan(dispatchView(
    'if not request.user.is_authenticated:',
    '    return self.handle_no_permission()',
    "Order.objects.create(note='draft')",
    'return super().dispatch(request, *args, **kwargs)'
  ));
  assert.equal(route(r, '/orders/', 'POST').auth, 'protected');
});

test('Django: a write in dispatch() for a signed-in user only, or to kwargs, stays protected', async () => {
  for (const first of [
    ['if request.user.is_authenticated:', '    Visit.objects.create(user=request.user)'],
    ['if request.user.is_authenticated and self.track:', '    Visit.objects.create(user=request.user)'],
    ["kwargs.update({'tenant': 1})"],
  ]) {
    const r = await scan(dispatchView(...first, 'return super().dispatch(request, *args, **kwargs)'));
    assert.equal(route(r, '/orders/', 'POST').auth, 'protected', first.join(' '));
  }
});

test('Django: a conditional write in dispatch() before super().dispatch() is not protected', async () => {
  for (const first of [
    ['if request.GET:', "    Order.objects.create(note='draft')"],
    ['if request.user.is_authenticated or self.track:', "    Order.objects.create(note='draft')"],
    ['if request.user.is_authenticated:', '    pass', "Order.objects.create(note='draft')"],
    ['if not request.user.is_authenticated:', "    Order.objects.create(note='draft')", '    return self.handle_no_permission()'],
    ['if not request.user.is_authenticated:', '    self.guest = True', "Order.objects.create(note='draft')"],
  ]) {
    const r = await scan(dispatchView(...first, 'return super().dispatch(request, *args, **kwargs)'));
    assert.notEqual(route(r, '/orders/', 'POST').auth, 'protected', first.join(' '));
  }
});

test('Django: a write in an APIView dispatch() before super().dispatch() is not protected', async () => {
  const files = dispatchView("Order.objects.create(note='draft')", 'return super().dispatch(request, *args, **kwargs)');
  files['app/views.py'] = files['app/views.py']
    .replace('from django.views import View', 'from rest_framework.permissions import IsAuthenticated\nfrom rest_framework.views import APIView')
    .replace('(LoginRequiredMixin, View):', '(APIView):\n    permission_classes = [IsAuthenticated]');
  const r = await scan(files);
  assert.equal(route(r, '/orders/', 'POST').auth, 'unknown');
});

test('Django: safe exits, redirect_to_login, or-checks and plain collections do not undo a body check', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.conf import settings',
      'from django.contrib.auth.views import redirect_to_login',
      'from django.http import Http404, HttpResponseNotAllowed, HttpResponseNotFound, JsonResponse',
      'from django.shortcuts import redirect',
      '',
      'def method_not_allowed(request):',
      "    if request.method != 'POST':",
      "        return HttpResponseNotAllowed(['POST'])",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def not_found_raise(request, slug=None):',
      '    if not slug:',
      '        raise Http404',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def not_found_response(request, slug=None):',
      '    if not slug:',
      '        return HttpResponseNotFound()',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def write_then_method_exit(request):',
      '    Post.objects.create(title=request.POST)',
      "    if request.method != 'POST':",
      "        return HttpResponseNotAllowed(['POST'])",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def login_redirect(request):',
      '    if not request.user.is_authenticated:',
      '        return redirect_to_login(request.path)',
      '    return JsonResponse(private_items())',
      '',
      'def or_active(request):',
      '    if not request.user.is_authenticated or not request.user.is_active:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def or_staff_active(request):',
      '    if (not request.user.is_staff) or (request.user.is_active == False):',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def or_anonymous_active(request):',
      '    if request.user.is_anonymous or not request.user.is_active:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def or_setting(request):',
      '    if not request.user.is_authenticated or settings.STRICT:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def or_positive(request):',
      '    if request.user.is_authenticated or not request.user.is_active:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def seen_add(request):',
      '    seen = set()',
      '    seen.add(1)',
      '    seen.discard(1)',
      '    items = []',
      '    items.append(1)',
      '    items.extend([2])',
      '    items.remove(1)',
      '    items.clear()',
      '    data = {}',
      "    data.update({'seen': True})",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def seen_add_in_branch(request):',
      '    seen = set()',
      '    if not request.user.is_authenticated:',
      '        seen.add(1)',
      "        return redirect('login')",
      '    return JsonResponse(private_items())',
      '',
      'def m2m_add(request, post, tag):',
      '    post.tags.add(tag)',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def bare_m2m_add(request, post, tag):',
      '    tags = post.tags',
      '    tags.add(tag)',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def queryset_update(request):',
      "    Post.objects.filter(pk=1).update(title='x')",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def object_save(request, post):',
      '    post.save()',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def object_delete(request, post):',
      '    post.delete()',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('method-not-allowed/', views.method_not_allowed),",
      "    path('not-found-raise/', views.not_found_raise),",
      "    path('not-found-response/', views.not_found_response),",
      "    path('write-then-method-exit/', views.write_then_method_exit),",
      "    path('login-redirect/', views.login_redirect),",
      "    path('or-active/', views.or_active),",
      "    path('or-staff-active/', views.or_staff_active),",
      "    path('or-anonymous-active/', views.or_anonymous_active),",
      "    path('or-setting/', views.or_setting),",
      "    path('or-positive/', views.or_positive),",
      "    path('seen-add/', views.seen_add),",
      "    path('seen-add-in-branch/', views.seen_add_in_branch),",
      "    path('m2m-add/', views.m2m_add),",
      "    path('bare-m2m-add/', views.bare_m2m_add),",
      "    path('queryset-update/', views.queryset_update),",
      "    path('object-save/', views.object_save),",
      "    path('object-delete/', views.object_delete),",
      ']'
    )
  });
  for (const p of ['method-not-allowed', 'not-found-raise', 'not-found-response', 'login-redirect',
    'or-active', 'or-staff-active', 'or-anonymous-active', 'seen-add', 'seen-add-in-branch']) {
    assert.equal(route(r, `/${p}/`)?.auth, 'protected', p);
  }
  for (const p of ['write-then-method-exit', 'or-setting', 'or-positive', 'm2m-add', 'bare-m2m-add',
    'queryset-update', 'object-save', 'object-delete']) {
    assert.equal(route(r, `/${p}/`)?.auth, 'unprotected', p);
  }
});

test('Django: a plain collection in dispatch() is not a write, a related manager is', async () => {
  const plain = await scan(dispatchView(
    'seen = set()',
    'seen.add(1)',
    'return super().dispatch(request, *args, **kwargs)'
  ));
  assert.equal(route(plain, '/orders/', 'POST').auth, 'protected');
  const related = await scan(dispatchView(
    'self.order.tags.add(1)',
    'return super().dispatch(request, *args, **kwargs)'
  ));
  assert.notEqual(route(related, '/orders/', 'POST').auth, 'protected');
});

test('Django: a write through an unrecognised receiver is still a write', async () => {
  const r = await scan({
    'app/views.py': L(
      'from django.http import JsonResponse',
      'from django.shortcuts import redirect',
      '',
      'def cart_add(request):',
      '    cart = Cart(request)',
      '    cart.add(1)',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def helper_tags(request):',
      '    tags = get_tags(1)',
      '    tags.add(1)',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def listed_save(request):',
      '    posts = list(Post.objects.all())',
      '    posts[0].save()',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def reassigned_update(request):',
      '    posts = []',
      '    posts = Post.objects.all()',
      "    posts.update(title='x')",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def multiline_create(request):',
      '    (Post.objects',
      "        .create(title='x'))",
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def cart_add_in_branch(request):',
      '    cart = Cart(request)',
      '    if not request.user.is_authenticated:',
      '        cart.add(1)',
      "        return redirect('login')",
      '    return JsonResponse({})',
      '',
      'def tags_set(request, post):',
      '    post.tags.set([1])',
      '    if not request.user.is_authenticated:',
      "        return redirect('login')",
      '    return JsonResponse({})'
    ),
    'app/urls.py': L(
      'from django.urls import path',
      'from . import views',
      'urlpatterns = [',
      "    path('cart-add/', views.cart_add),",
      "    path('helper-tags/', views.helper_tags),",
      "    path('listed-save/', views.listed_save),",
      "    path('reassigned-update/', views.reassigned_update),",
      "    path('multiline-create/', views.multiline_create),",
      "    path('cart-add-in-branch/', views.cart_add_in_branch),",
      "    path('tags-set/', views.tags_set),",
      ']'
    )
  });
  for (const p of ['cart-add', 'helper-tags', 'listed-save', 'reassigned-update',
    'multiline-create', 'cart-add-in-branch', 'tags-set']) {
    assert.equal(route(r, `/${p}/`)?.auth, 'unprotected', p);
  }
});

test('Django: a related manager assigned in dispatch() is a write before super()', async () => {
  const r = await scan(dispatchView(
    'tags = self.order.tags',
    'tags.add(1)',
    'return super().dispatch(request, *args, **kwargs)'
  ));
  assert.notEqual(route(r, '/orders/', 'POST').auth, 'protected');
});

test('Django: a plain local does not hide a write on a manager with the same name', async () => {
  const writes = {
    'same-attribute': ['tags = []', 'post.tags.add(*tags)'],
    'set-from-list': ['tags = [1]', 'post.tags.set(tags)'],
    'indexed-literal': ['tags = [post.tags][0]', 'tags.add(1)'],
    'ternary': ['tags = [] if pk else post.tags', 'tags.add(1)'],
    'for-target': ['tags = []', 'for tags in tag_sets():', '    tags.clear()'],
    'tuple': ['tags = []', 'tags, n = post.tags, 1', 'tags.add(1)'],
    'with-as': ['tags = []', 'with open_tags() as tags:', '    tags.add(1)'],
    'walrus': ['tags = []', 'if (tags := post.tags):', '    tags.add(1)'],
    'annotated': ['tags = []', 'tags: object = post.tags', 'tags.add(1)']
  };
  const safe = {
    'multiline-dict': ['data = {', "    'a': 1,", '}', "data.update({'b': 2})"],
    'passed-on': ['tags = set()', 'tags.add(1)', 'log(tags=tags)']
  };
  const all = Object.entries({ ...writes, ...safe });
  const r = await scan({
    'app/views.py': L(
      'from django.http import JsonResponse',
      'from django.shortcuts import redirect',
      ...all.flatMap(([, body], i) => ['', `def v${i}(request, post=None, pk=None):`, ...body.map(l => `    ${l}`),
        '    if not request.user.is_authenticated:', "        return redirect('login')", '    return JsonResponse({})'])
    ),
    'app/urls.py': L('from django.urls import path', 'from . import views', 'urlpatterns = [',
      ...all.map(([name], i) => `    path('${name}/', views.v${i}),`), ']')
  });
  for (const name of Object.keys(writes)) assert.equal(route(r, `/${name}/`)?.auth, 'unprotected', name);
  for (const name of Object.keys(safe)) assert.equal(route(r, `/${name}/`)?.auth, 'protected', name);
  const dispatch = await scan(dispatchView('tags = []', 'self.order.tags.add(*tags)', 'return super().dispatch(request, *args, **kwargs)'));
  assert.notEqual(route(dispatch, '/orders/', 'POST').auth, 'protected');
});
