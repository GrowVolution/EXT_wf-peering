from webfluid.exceptions import FrameworkException
from webfluid.extensions import FluidExtension
from webfluid.utils import enabled
from jinja2 import FileSystemLoader, PrefixLoader
from pathlib import Path
import json

PACKAGE = Path(__file__).resolve().parent
EXT_ID = "wf-peering"
PREFIX = EXT_ID.replace('-', '_')
ASSETS = f"/{EXT_ID}/static"
I18N_PREFIX = "PEERING_"


class Peering(FluidExtension):
    def __init__(self, fluid=None, *args, **kwargs):
        self._fluid = None
        self._role = None
        self._texts = ()
        super().__init__(fluid, *args, **kwargs)

    def expand_fluid(self, fluid, role=None, root=None, *_, **__):
        from wf_peering.role import NodeRole, use

        if self._fluid is not None:
            if self._fluid is fluid and role in (None, self._role): return
            raise FrameworkException(f"{EXT_ID} is already expanded for another application or role.")
        if not isinstance(role, NodeRole):
            raise FrameworkException(
                f"{EXT_ID} needs a NodeRole: the application that expands it runs the app, master or peer role."
            )
        if not enabled("EXT_SQLALCHEMY"):
            raise FrameworkException(f"EXT_SQLALCHEMY is required for {EXT_ID} to work.")
        if not enabled("EXT_BABEL"):
            raise FrameworkException(f"EXT_BABEL is required for {EXT_ID} to work.")

        from wf_peering.settings import configure
        settings = configure(fluid.config, role.name, Path(root) if root else Path(fluid.project_root))
        use(role)

        from wf_peering.models import set_bind
        set_bind(fluid.config.get("PEERING_MODELS_DB_BIND"))

        from wf_peering.services import IdentityService
        IdentityService.setup()

        from webfluid.core.ext import babel
        from wf_peering.i18n import translations
        babel.update_translations("messages", translations)
        self._texts = tuple(json.loads((PACKAGE / "i18n" / "default.json").read_text(encoding="utf-8")))

        if role.serves_ui:
            fluid.static_files.add(ASSETS, PACKAGE / "static", f"{PREFIX}_static")
            fluid.static_prefixes.add(ASSETS)
            fluid.add_template_loader(PrefixLoader({
                PREFIX: FileSystemLoader(PACKAGE / "templates")
            }))

        if settings.schedule:
            if not enabled("EXT_SCHEDULING"):
                raise FrameworkException(f"EXT_SCHEDULING is required for {EXT_ID}, or set PEERING_SCHEDULE = False.")
            from wf_peering.jobs import schedule
            schedule()

        self._fluid = fluid
        self._role = role

    async def texts(self) -> dict:
        from webfluid.core.ext import babel
        return { key.removeprefix(I18N_PREFIX): await babel.agettext(key) for key in self._texts }

    async def render_status(self, api: str) -> str:
        if self._fluid is None: Peering.raise_unexpanded()
        from webfluid.extensions.babel import get_locale
        from wf_peering.services import IdentityService
        from wf_peering.settings import settings
        texts = await self.texts()
        return await self._fluid.render(
            f"{PREFIX}/status.html", role=settings.role, node=IdentityService.node_id(), host=settings.assessed,
            api=api, static=ASSETS, texts=texts, lang=get_locale().language, debug=settings.debug
        )

    @property
    def role(self):
        if self._role is None: Peering.raise_unexpanded()
        return self._role


peering = Peering()
