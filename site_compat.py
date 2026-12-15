"""Small, explicit site compatibility policy; ordinary transport stays generic.
No access-control checks, challenge results or application data are modified.
"""
from urllib.parse import urlsplit

# These applications derive their router or locale from window.location.
# Give their module globals the existing logical URL/document facade. Keeping
# this opt-in avoids changing native Document semantics for unrelated sites.
LOGICAL_WINDOW_MODULE_HOSTS=frozenset({'speed.cloudflare.com','www.nicovideo.jp','nicovideo.jp','developer.mozilla.org','mermaid.live','markmap.js.org'})

def logical_window_modules(url):
    p=urlsplit(url);host=(p.hostname or '').lower()
    return host in LOGICAL_WINDOW_MODULE_HOSTS or (host=='resource.video.nimg.jp' and p.path.startswith('/web/scripts/nvpc_next/'))

# The same narrow URL-read adapter is enabled only for validated SPA families.
# It changes neither arbitrary Window members nor application data strings.
URL_IDENTITY_HOSTS=frozenset({'www.twitch.tv','twitch.tv','assets.twitch.tv','www.openstreetmap.org','openstreetmap.org','squoosh.app','mermaid.live','markmap.js.org','github.com','github.githubassets.com','www.nicovideo.jp','nicovideo.jp','embed.nicovideo.jp','assets.embed.res.nimg.jp'})
def url_identity_scripts(url):
    p=urlsplit(url)
    return (p.hostname or '').lower() in URL_IDENTITY_HOSTS or ((p.hostname or '').lower()=='resource.video.nimg.jp' and p.path.startswith('/web/scripts/nvpc'))
