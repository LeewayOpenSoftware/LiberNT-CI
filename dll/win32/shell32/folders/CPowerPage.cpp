/*
 * PROJECT:     shell32
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Control Panel > System and Security > Power Options: the "Choose or customize a power plan"
 *              page, drawn in the Explorer view pane
 *
 * Same arrangement as the System page: a PIDL of CPersonalizationFolder, the address bar, Back, Forward
 * and Up belong to Explorer, this view draws the left task pane and the plan list. The plans come from
 * powrprof (loaded on demand), colours from the system palette. powercfg.cpl is not touched: the plan
 * settings open its dialog.
 */

#include <precomp.h>
#include "CPersonalizationFolder.h"

#define PW_MAX_HITS  16
#define PW_MAX_PLANS 8
#define PW_CPL_ROOT  L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}\\::{21EC2020-3AEA-1069-A2DD-08002B30309D}"

enum PWACT
{
    PWACT_HOME,
    PWACT_BUTTONS,
    PWACT_LID,
    PWACT_CREATE,
    PWACT_DISPLAY,
    PWACT_SLEEP,
    PWACT_SELECT,       /* arg: plan index */
    PWACT_SETTINGS,     /* arg: plan index */
    PWACT_MORE
};

struct PWHIT
{
    RECT rc;
    PWACT act;
    int arg;
    BOOL enabled;
};

struct PWPLAN
{
    GUID guid;
    WCHAR name[96];
    BOOL active;
    BOOL balanced;
};

typedef DWORD (WINAPI *PFN_PWRENUM)(HKEY, const GUID *, const GUID *, ULONG, ULONG, UCHAR *, DWORD *);
typedef DWORD (WINAPI *PFN_PWRGETACTIVE)(HKEY, GUID **);
typedef DWORD (WINAPI *PFN_PWRSETACTIVE)(HKEY, const GUID *);
typedef DWORD (WINAPI *PFN_PWRNAME)(HKEY, const GUID *, const GUID *, const GUID *, UCHAR *, DWORD *);

static const GUID PW_GUID_BALANCED = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
static const GUID PW_GUID_HIGH = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
static const GUID PW_GUID_SAVER = { 0xa1841308, 0x3541, 0x4fab, { 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a } };

static BOOL PwIsSpanish(VOID)
{
    return PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_SPANISH;
}

static PCWSTR PwText(PCWSTR en, PCWSTR es)
{
    return PwIsSpanish() ? es : en;
}

class CPowerView :
    public CComObjectRootEx<CComMultiThreadModelNoCS>,
    public CWindowImpl<CPowerView, CWindow, CControlWinTraits>,
    public IShellView
{
private:
    LPITEMIDLIST m_pidlRoot;
    CComPtr<IShellBrowser> m_psb;
    FOLDERSETTINGS m_fs;
    HFONT m_fontText, m_fontLink, m_fontTitle, m_fontBold;
    int m_dpi;
    int m_hot;
    int m_focus;
    PWHIT m_hits[PW_MAX_HITS];
    int m_hitCount;
    BOOL m_pane;   /* drawing the left task pane: plain text at rest, underlined link colour on hover */
    PWPLAN m_plans[PW_MAX_PLANS];
    int m_planCount;
    BOOL m_showMore;

    int S(int v) { return MulDiv(v, m_dpi, 96); }

    VOID Gather()
    {
        HMODULE hPwr = LoadLibraryW(L"powrprof.dll");
        GUID active = { 0 };
        BOOL haveActive = FALSE;

        m_planCount = 0;
        if (!hPwr)
            return;
        PFN_PWRENUM pEnum = (PFN_PWRENUM)GetProcAddress(hPwr, "PowerEnumerate");
        PFN_PWRGETACTIVE pGet = (PFN_PWRGETACTIVE)GetProcAddress(hPwr, "PowerGetActiveScheme");
        PFN_PWRNAME pName = (PFN_PWRNAME)GetProcAddress(hPwr, "PowerReadFriendlyName");
        if (pGet)
        {
            GUID *pg = NULL;
            if (pGet(NULL, &pg) == ERROR_SUCCESS && pg)
            {
                active = *pg;
                haveActive = TRUE;
                LocalFree(pg);
            }
        }
        if (pEnum)
        {
            for (ULONG i = 0; m_planCount < PW_MAX_PLANS; i++)
            {
                GUID g;
                DWORD cb = sizeof(g);
                if (pEnum(NULL, NULL, NULL, 16 /* ACCESS_SCHEME */, i, (UCHAR *)&g, &cb) != ERROR_SUCCESS)
                    break;
                PWPLAN &p = m_plans[m_planCount++];
                p.guid = g;
                p.active = haveActive && IsEqualGUID(g, active);
                p.balanced = IsEqualGUID(g, PW_GUID_BALANCED);
                ZeroMemory(p.name, sizeof(p.name));
                /* the three built-in plans always use our localized names: powrprof returns a plain
                   English FriendlyName for them; custom plans keep the name the user gave them */
                BOOL known = p.balanced || IsEqualGUID(g, PW_GUID_HIGH) || IsEqualGUID(g, PW_GUID_SAVER);
                if (pName && !known)
                {
                    DWORD cbName = sizeof(p.name) - sizeof(WCHAR);
                    if (pName(NULL, &g, NULL, NULL, (UCHAR *)p.name, &cbName) != ERROR_SUCCESS)
                        p.name[0] = UNICODE_NULL;
                }
                if (known || !p.name[0] || p.name[0] == L'@')
                {
                    PCWSTR n = p.balanced ? PwText(L"Balanced", L"Equilibrado") :
                               (IsEqualGUID(g, PW_GUID_HIGH) ? PwText(L"High performance", L"Alto rendimiento") :
                               (IsEqualGUID(g, PW_GUID_SAVER) ? PwText(L"Power saver", L"Economizador de energ\x00ED" L"a") :
                                PwText(L"Custom plan", L"Plan personalizado")));
                    StringCchCopyW(p.name, _countof(p.name), n);
                }
            }
        }
        FreeLibrary(hPwr);
    }

    BOOL ShowPlan(const PWPLAN &p) { return m_showMore || p.balanced || p.active; }

    PCWSTR PlanNote(const PWPLAN &p)
    {
        if (p.balanced)
            return PwText(L"Automatically balances performance with energy consumption on capable hardware.",
                          L"Equilibra autom\x00E1ticamente el rendimiento con el consumo de energ\x00ED" L"a en hardware compatible.");
        if (IsEqualGUID(p.guid, PW_GUID_HIGH))
            return PwText(L"Favors performance, but may use more energy.",
                          L"Favorece el rendimiento, pero puede usar m\x00E1s energ\x00ED" L"a.");
        if (IsEqualGUID(p.guid, PW_GUID_SAVER))
            return PwText(L"Saves energy by reducing your computer's performance where possible.",
                          L"Ahorra energ\x00ED" L"a reduciendo el rendimiento del equipo cuando es posible.");
        return L"";
    }

    VOID CreateFonts()
    {
        LOGFONTW lf;
        GetObjectW(GetStockObject(DEFAULT_GUI_FONT), sizeof(lf), &lf);
        lf.lfWeight = FW_NORMAL;
        m_fontText = CreateFontIndirectW(&lf);
        lf.lfWeight = FW_BOLD;
        m_fontBold = CreateFontIndirectW(&lf);
        lf.lfWeight = FW_NORMAL;
        lf.lfUnderline = TRUE;
        m_fontLink = CreateFontIndirectW(&lf);
        lf.lfUnderline = FALSE;
        lf.lfHeight = lf.lfHeight * 3 / 2;
        m_fontTitle = CreateFontIndirectW(&lf);
    }

    VOID DeleteArt()
    {
        if (m_fontText) DeleteObject(m_fontText);
        if (m_fontLink) DeleteObject(m_fontLink);
        if (m_fontTitle) DeleteObject(m_fontTitle);
        if (m_fontBold) DeleteObject(m_fontBold);
        m_fontText = m_fontLink = m_fontTitle = m_fontBold = NULL;
    }

    int TextW(HDC hdc, PCWSTR t)
    {
        SIZE sz;
        GetTextExtentPoint32W(hdc, t, lstrlenW(t), &sz);
        return sz.cx;
    }

    VOID Text(HDC hdc, PCWSTR t, int x, int y, COLORREF c)
    {
        SetTextColor(hdc, c);
        TextOutW(hdc, x, y, t, lstrlenW(t));
    }

    int Link(HDC hdc, PCWSTR t, int x, int y, PWACT act, int arg)
    {
        SelectObject(hdc, m_fontLink);
        int tw = TextW(hdc, t), h = S(16);
        COLORREF c = (m_hitCount == m_hot) ? GetSysColor(COLOR_HIGHLIGHT) : GetSysColor(COLOR_HOTLIGHT);
        if (m_pane)
        {
            BOOL hot = (m_hitCount == m_hot);
            SelectObject(hdc, hot ? m_fontLink : m_fontText);
            c = GetSysColor(hot ? COLOR_HOTLIGHT : COLOR_WINDOWTEXT);
        }
        Text(hdc, t, x, y, c);
        if (m_hitCount == m_focus && GetFocus() == m_hWnd)
        {
            RECT rf = { x - 2, y - 2, x + tw + 2, y + h + 2 };
            SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
            DrawFocusRect(hdc, &rf);
        }
        if (m_hitCount < PW_MAX_HITS)
        {
            PWHIT &hit = m_hits[m_hitCount++];
            SetRect(&hit.rc, x, y - 1, x + tw, y + h + 1);
            hit.act = act;
            hit.arg = arg;
            hit.enabled = TRUE;
        }
        return tw;
    }

    /* The radio button and the plan name, one hit area */
    VOID Radio(HDC hdc, const PWPLAN &p, int idx, int x, int y)
    {
        int d = S(14);
        RECT rr = { x, y + S(1), x + d, y + S(1) + d };
        HPEN pen = CreatePen(PS_SOLID, 1, GetSysColor(COLOR_WINDOWTEXT));
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        HGDIOBJ oldBr = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Ellipse(hdc, rr.left, rr.top, rr.right, rr.bottom);
        if (p.active)
        {
            HBRUSH br = CreateSolidBrush(GetSysColor(COLOR_WINDOWTEXT));
            SelectObject(hdc, br);
            Ellipse(hdc, rr.left + S(4), rr.top + S(4), rr.right - S(4), rr.bottom - S(4));
            SelectObject(hdc, GetStockObject(NULL_BRUSH));
            DeleteObject(br);
        }
        SelectObject(hdc, oldBr);
        SelectObject(hdc, oldPen);
        DeleteObject(pen);

        WCHAR label[160];
        if (p.balanced)
            StringCchPrintfW(label, _countof(label), L"%s %s", p.name, PwText(L"[Recommended]", L"[Recomendado]"));
        else
            StringCchCopyW(label, _countof(label), p.name);
        SelectObject(hdc, m_fontBold);
        int tw = TextW(hdc, label);
        Text(hdc, label, x + d + S(8), y, GetSysColor(COLOR_WINDOWTEXT));
        if (m_hitCount == m_focus && GetFocus() == m_hWnd)
        {
            RECT rf = { x - 3, y - 3, x + d + S(8) + tw + 3, y + S(18) };
            SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
            DrawFocusRect(hdc, &rf);
        }
        if (m_hitCount < PW_MAX_HITS)
        {
            PWHIT &hit = m_hits[m_hitCount++];
            SetRect(&hit.rc, x, y - 1, x + d + S(8) + tw, y + S(18));
            hit.act = PWACT_SELECT;
            hit.arg = idx;
            hit.enabled = TRUE;
        }
    }

    VOID Draw(HDC hdc, const RECT *prc)
    {
        const int pane = S(240);
        const int x0 = pane + S(32);
        const int right = prc->right - S(28);
        int y = S(24);

        FillRect(hdc, prc, (HBRUSH)(UINT_PTR)(COLOR_WINDOW + 1));
        SetBkMode(hdc, TRANSPARENT);
        m_hitCount = 0;

        /* left task pane */
        m_pane = TRUE;
        int ly = S(20);
        SelectObject(hdc, m_fontText);
        Link(hdc, PwText(L"Control Panel Home", L"Inicio del Panel de control"), S(14), ly, PWACT_HOME, 0);
        ly += S(36);
        Link(hdc, PwText(L"Choose what the power buttons do", L"Elegir el comportamiento del bot\x00F3n de energ\x00ED" L"a"),
             S(14), ly, PWACT_BUTTONS, 0);
        ly += S(24);
        Link(hdc, PwText(L"Choose what closing the lid does", L"Elegir el comportamiento al cerrar la tapa"),
             S(14), ly, PWACT_LID, 0);
        ly += S(24);
        Link(hdc, PwText(L"Create a power plan", L"Crear un plan de energ\x00ED" L"a"), S(14), ly, PWACT_CREATE, 0);
        ly += S(24);
        Link(hdc, PwText(L"Choose when to turn off the display", L"Elegir cu\x00E1ndo se apaga la pantalla"),
             S(14), ly, PWACT_DISPLAY, 0);
        ly += S(24);
        Link(hdc, PwText(L"Change when the computer sleeps", L"Cambiar cu\x00E1ndo se suspende el equipo"),
             S(14), ly, PWACT_SLEEP, 0);

        m_pane = FALSE;

        /* title */
        SelectObject(hdc, m_fontTitle);
        Text(hdc, PwText(L"Choose or customize a power plan", L"Elegir o personalizar un plan de energ\x00ED" L"a"),
             x0, y, GetSysColor(COLOR_HOTLIGHT));
        y += S(40);
        SelectObject(hdc, m_fontText);
        RECT rt = { x0, y, right, y + S(60) };
        SetTextColor(hdc, GetSysColor(COLOR_WINDOWTEXT));
        y += DrawTextW(hdc, PwText(
            L"A power plan is a collection of hardware and system settings (like display brightness, sleep, etc.) that manages how your computer uses power.",
            L"Un plan de energ\x00ED" L"a es un conjunto de configuraciones de hardware y del sistema (como el brillo de la pantalla, la suspensi\x00F3n, etc.) que administra c\x00F3mo usa energ\x00ED" L"a el equipo."),
            -1, &rt, DT_WORDBREAK | DT_NOPREFIX);
        y += S(18);

        SelectObject(hdc, m_fontBold);
        Text(hdc, PwText(L"Preferred plans", L"Planes preferidos"), x0, y, GetSysColor(COLOR_WINDOWTEXT));
        y += S(30);

        int shown = 0;
        for (int i = 0; i < m_planCount; i++)
        {
            const PWPLAN &p = m_plans[i];
            if (!ShowPlan(p))
                continue;
            shown++;
            Radio(hdc, p, i, x0, y);
            int lx = right - S(190);
            if (lx < x0 + S(260))
                lx = x0 + S(260);
            Link(hdc, PwText(L"Change plan settings", L"Cambiar la configuraci\x00F3n del plan"), lx, y, PWACT_SETTINGS, i);
            y += S(22);
            PCWSTR note = PlanNote(p);
            if (note[0])
            {
                SelectObject(hdc, m_fontText);
                RECT rn = { x0 + S(22), y, right, y + S(40) };
                SetTextColor(hdc, GetSysColor(COLOR_GRAYTEXT));
                y += DrawTextW(hdc, note, -1, &rn, DT_WORDBREAK | DT_NOPREFIX);
            }
            y += S(18);
        }
        if (m_planCount > shown || m_showMore)
        {
            Link(hdc, m_showMore ? PwText(L"Hide additional plans", L"Ocultar planes adicionales")
                                 : PwText(L"Show additional plans", L"Mostrar planes adicionales"),
                 x0, y, PWACT_MORE, 0);
        }
    }

    int HitTest(POINT pt)
    {
        for (int i = 0; i < m_hitCount; i++)
            if (PtInRect(&m_hits[i].rc, pt))
                return i;
        return -1;
    }

    VOID OpenPowerCpl()
    {
        ShellExecuteW(m_hWnd, NULL, L"rundll32.exe", L"shell32.dll,Control_RunDLL powercfg.cpl", NULL, SW_SHOWNORMAL);
    }

    VOID Activate(PWACT act, int arg)
    {
        switch (act)
        {
            case PWACT_HOME:
            {
                PIDLIST_ABSOLUTE pidl = NULL;
                if (m_psb && SUCCEEDED(SHParseDisplayName(PW_CPL_ROOT, NULL, &pidl, 0, NULL)) && pidl)
                    PersNavigateOutside(m_psb, pidl);
                break;
            }
            case PWACT_SELECT:
            {
                if (arg < 0 || arg >= m_planCount || m_plans[arg].active)
                    break;
                HMODULE hPwr = LoadLibraryW(L"powrprof.dll");
                if (hPwr)
                {
                    PFN_PWRSETACTIVE pSet = (PFN_PWRSETACTIVE)GetProcAddress(hPwr, "PowerSetActiveScheme");
                    if (pSet)
                        pSet(NULL, &m_plans[arg].guid);
                    FreeLibrary(hPwr);
                }
                Gather();
                InvalidateRect(NULL, FALSE);
                break;
            }
            case PWACT_MORE:
                m_showMore = !m_showMore;
                m_focus = -1;
                InvalidateRect(NULL, FALSE);
                break;
            default:
                /* buttons, lid, create, display, sleep, plan settings: the powercfg dialog */
                OpenPowerCpl();
                break;
        }
    }

    LRESULT OnCreate(UINT, WPARAM, LPARAM, BOOL &)
    {
        HDC hdcs = ::GetDC(NULL);
        m_dpi = hdcs ? GetDeviceCaps(hdcs, LOGPIXELSX) : 96;
        if (hdcs)
            ::ReleaseDC(NULL, hdcs);
        CreateFonts();
        Gather();
        return 0;
    }
    LRESULT OnDestroy(UINT, WPARAM, LPARAM, BOOL &)
    {
        DeleteArt();
        return 0;
    }
    LRESULT OnSize(UINT, WPARAM, LPARAM, BOOL &)
    {
        InvalidateRect(NULL, TRUE);
        return 0;
    }
    LRESULT OnEraseBkgnd(UINT, WPARAM, LPARAM, BOOL &) { return 1; }
    LRESULT OnPaint(UINT, WPARAM, LPARAM, BOOL &)
    {
        PAINTSTRUCT ps;
        RECT rc;
        HDC hdc = BeginPaint(&ps);
        GetClientRect(&rc);
        HDC mem = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, rc.right, rc.bottom);
        HGDIOBJ old = SelectObject(mem, bmp);
        Draw(mem, &rc);
        BitBlt(hdc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(&ps);
        return 0;
    }
    LRESULT OnMouseMove(UINT, WPARAM, LPARAM lParam, BOOL &)
    {
        POINT pt = { (short)LOWORD(lParam), (short)HIWORD(lParam) };
        int hot = HitTest(pt);
        if (hot >= 0 && !m_hits[hot].enabled)
            hot = -1;
        if (hot != m_hot)
        {
            m_hot = hot;
            InvalidateRect(NULL, FALSE);
        }
        return 0;
    }
    LRESULT OnLButtonUp(UINT, WPARAM, LPARAM lParam, BOOL &)
    {
        POINT pt = { (short)LOWORD(lParam), (short)HIWORD(lParam) };
        int hit = HitTest(pt);
        if (hit >= 0 && m_hits[hit].enabled)
            Activate(m_hits[hit].act, m_hits[hit].arg);
        return 0;
    }
    /* Tab and Shift+Tab walk the links, Enter and Space activate. Returns FALSE when the key leaves the page. */
    BOOL HandleKey(UINT vk)
    {
        if (vk == VK_TAB)
        {
            BOOL back = GetKeyState(VK_SHIFT) < 0;
            int next = m_focus < 0 ? (back ? m_hitCount - 1 : 0) : m_focus + (back ? -1 : 1);
            if (next < 0 || next >= m_hitCount)
            {
                m_focus = -1;
                InvalidateRect(NULL, FALSE);
                return FALSE;
            }
            m_focus = next;
            InvalidateRect(NULL, FALSE);
            return TRUE;
        }
        if ((vk == VK_RETURN || vk == VK_SPACE) && m_focus >= 0 && m_focus < m_hitCount && m_hits[m_focus].enabled)
        {
            Activate(m_hits[m_focus].act, m_hits[m_focus].arg);
            return TRUE;
        }
        if ((vk == VK_DOWN || vk == VK_RIGHT) && m_hitCount)
            return HandleKeyStep(1);
        if ((vk == VK_UP || vk == VK_LEFT) && m_hitCount)
            return HandleKeyStep(-1);
        return FALSE;
    }
    BOOL HandleKeyStep(int d)
    {
        int next = m_focus < 0 ? (d > 0 ? 0 : m_hitCount - 1) : (m_focus + d + m_hitCount) % m_hitCount;
        m_focus = next;
        InvalidateRect(NULL, FALSE);
        return TRUE;
    }
    LRESULT OnGetDlgCode(UINT, WPARAM, LPARAM, BOOL &) { return DLGC_WANTARROWS | DLGC_WANTTAB | DLGC_WANTCHARS; }
    LRESULT OnKeyDown(UINT, WPARAM wParam, LPARAM, BOOL &bHandled)
    {
        bHandled = HandleKey((UINT)wParam);
        return 0;
    }
    LRESULT OnFocusChange(UINT, WPARAM, LPARAM, BOOL &bHandled)
    {
        if (m_focus < 0 && m_hitCount)
            m_focus = 0;
        InvalidateRect(NULL, FALSE);
        bHandled = FALSE;
        return 0;
    }
    LRESULT OnSetCursor(UINT, WPARAM, LPARAM, BOOL &bHandled)
    {
        POINT pt;
        GetCursorPos(&pt);
        ScreenToClient(&pt);
        int hit = HitTest(pt);
        if (hit >= 0 && m_hits[hit].enabled)
        {
            SetCursor(LoadCursorW(NULL, IDC_HAND));
            return TRUE;
        }
        bHandled = FALSE;
        return 0;
    }

    BEGIN_COM_MAP(CPowerView)
    COM_INTERFACE_ENTRY_IID(IID_IShellView, IShellView)
    COM_INTERFACE_ENTRY_IID(IID_IOleWindow, IShellView)
    END_COM_MAP()

    /* as CPersonalizationView: the window keeps a reference until its final message */
    void OnFinalMessage(HWND) override
    {
        static_cast<IShellView *>(this)->Release();
    }

    BEGIN_MSG_MAP(CPowerView)
    MESSAGE_HANDLER(WM_CREATE, OnCreate)
    MESSAGE_HANDLER(WM_DESTROY, OnDestroy)
    MESSAGE_HANDLER(WM_SIZE, OnSize)
    MESSAGE_HANDLER(WM_ERASEBKGND, OnEraseBkgnd)
    MESSAGE_HANDLER(WM_PAINT, OnPaint)
    MESSAGE_HANDLER(WM_MOUSEMOVE, OnMouseMove)
    MESSAGE_HANDLER(WM_LBUTTONUP, OnLButtonUp)
    MESSAGE_HANDLER(WM_SETCURSOR, OnSetCursor)
    MESSAGE_HANDLER(WM_GETDLGCODE, OnGetDlgCode)
    MESSAGE_HANDLER(WM_KEYDOWN, OnKeyDown)
    MESSAGE_HANDLER(WM_SETFOCUS, OnFocusChange)
    MESSAGE_HANDLER(WM_KILLFOCUS, OnFocusChange)
    END_MSG_MAP()

public:
    DECLARE_WND_CLASS_EX(L"OrosiPowerPageView", CS_DBLCLKS, COLOR_WINDOW)

    CPowerView() :
        m_pidlRoot(NULL), m_fontText(NULL), m_fontLink(NULL), m_fontTitle(NULL), m_fontBold(NULL),
        m_dpi(96), m_hot(-1), m_focus(-1), m_hitCount(0), m_planCount(0), m_showMore(FALSE)
    {
        ZeroMemory(&m_fs, sizeof(m_fs));
    }

    ~CPowerView()
    {
        DeleteArt();
        if (m_pidlRoot)
            ILFree(m_pidlRoot);
    }

    HRESULT Initialize(PCIDLIST_ABSOLUTE pidlRoot)
    {
        m_pidlRoot = ILClone(pidlRoot);
        return m_pidlRoot ? S_OK : E_OUTOFMEMORY;
    }

    // IOleWindow
    STDMETHOD(GetWindow)(HWND *lphwnd) override
    {
        if (!lphwnd)
            return E_POINTER;
        *lphwnd = m_hWnd;
        return S_OK;
    }
    STDMETHOD(ContextSensitiveHelp)(BOOL) override { return E_NOTIMPL; }

    // IShellView
    STDMETHOD(TranslateAccelerator)(MSG *pmsg) override
    {
        /* Explorer hands the keys of the focused view here first */
        if (pmsg && pmsg->message == WM_KEYDOWN && m_hWnd && (pmsg->hwnd == m_hWnd || ::IsChild(m_hWnd, pmsg->hwnd)) &&
            GetFocus() == m_hWnd && (pmsg->wParam == VK_TAB || pmsg->wParam == VK_RETURN || pmsg->wParam == VK_SPACE))
            return HandleKey((UINT)pmsg->wParam) ? S_OK : S_FALSE;
        return S_FALSE;
    }
    STDMETHOD(EnableModeless)(BOOL) override { return S_OK; }
    STDMETHOD(UIActivate)(UINT uState) override
    {
        if (uState != SVUIA_DEACTIVATE && m_hWnd)
            SetFocus();
        return S_OK;
    }
    STDMETHOD(Refresh)() override
    {
        if (m_hWnd)
        {
            Gather();
            InvalidateRect(NULL, TRUE);
        }
        return S_OK;
    }
    STDMETHOD(CreateViewWindow)(IShellView *, LPCFOLDERSETTINGS lpfs, IShellBrowser *psb, RECT *prcView, HWND *phWnd) override
    {
        HWND hParent = NULL;
        RECT rc = { 0, 0, 0, 0 };

        if (m_hWnd)
            return E_UNEXPECTED;
        if (!lpfs || !psb || !phWnd)
            return E_INVALIDARG;
        *phWnd = NULL;
        if (FAILED_UNEXPECTEDLY(psb->GetWindow(&hParent)) || !hParent)
            return E_FAIL;
        if (prcView)
            rc = *prcView;
        m_fs = *lpfs;
        m_psb = psb;
        Create(hParent, rc, NULL, WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_TABSTOP);
        if (m_hWnd)
            static_cast<IShellView *>(this)->AddRef();
        if (!m_hWnd)
            return E_FAIL;
        *phWnd = m_hWnd;
        return S_OK;
    }
    STDMETHOD(DestroyViewWindow)() override
    {
        if (m_hWnd)
            DestroyWindow();
        m_psb.Release();
        return S_OK;
    }
    STDMETHOD(GetCurrentInfo)(LPFOLDERSETTINGS lpfs) override
    {
        if (!lpfs)
            return E_POINTER;
        *lpfs = m_fs;
        return S_OK;
    }
    STDMETHOD(AddPropertySheetPages)(DWORD, LPFNSVADDPROPSHEETPAGE, LPARAM) override { return E_NOTIMPL; }
    STDMETHOD(SaveViewState)() override { return S_OK; }
    STDMETHOD(SelectItem)(PCUITEMID_CHILD, SVSIF) override { return E_NOTIMPL; }
    STDMETHOD(GetItemObject)(UINT, REFIID, LPVOID *ppv) override
    {
        if (ppv)
            *ppv = NULL;
        return E_NOINTERFACE;
    }
};

HRESULT PowerPage_CreateView(PCIDLIST_ABSOLUTE pidlRoot, REFIID riid, LPVOID *ppvOut)
{
    CComPtr<CPowerView> pView;
    HRESULT hr = ShellObjectCreator(pView);
    if (SUCCEEDED(hr))
        hr = pView->Initialize(pidlRoot);
    if (FAILED_UNEXPECTEDLY(hr))
        return hr;
    return pView->QueryInterface(riid, ppvOut);
}
