from pathlib import Path
from typing import Any

from connectors_sdk import ListFromString
from models.configs import (
    ConfigBaseSettings,
    _ConfigLoaderConnector,
    _ConfigLoaderFeedly,
    _ConfigLoaderOCTI,
)
from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    YamlConfigSettingsSource,
)


class ConfigLoaderConnector(_ConfigLoaderConnector):
    """A concrete implementation of _ConfigLoaderConnector defining default connector configuration values."""

    id: str = Field(
        default="feedly--ChangeMe",
        description="A unique UUIDv4 identifier for this connector instance.",
    )
    name: str = Field(
        default="Feedly",
        description="Name of the connector.",
    )
    scope: ListFromString = Field(
        default=["feedly"],
        description="The scope or type of data the connector is importing, either a MIME type or Stix Object (for information only).",
    )


class ConfigLoader(ConfigBaseSettings):
    """Interface for loading global configuration settings."""

    opencti: _ConfigLoaderOCTI = Field(
        default_factory=_ConfigLoaderOCTI,
        description="OpenCTI configurations.",
    )
    connector: ConfigLoaderConnector = Field(
        default_factory=ConfigLoaderConnector,
        description="Connector configurations.",
    )
    feedly: _ConfigLoaderFeedly = Field(
        default_factory=_ConfigLoaderFeedly,
        description="Feedly configurations.",
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """
        Input: the settings class and the default sources from pydantic-settings.
        Process: layer the sources, highest priority first: environment
            variables, then a .env file in the connector folder if present,
            then config.yml in the connector folder if present. A value missing
            from a higher source is taken from the next one.
        Output: the ordered tuple of sources.
        """
        env_path = Path(__file__).parents[2] / ".env"
        yaml_path = Path(__file__).parents[2] / "config.yml"

        sources: list[PydanticBaseSettingsSource] = [
            EnvSettingsSource(
                settings_cls,
                env_ignore_empty=True,
            ),
        ]
        if env_path.exists():
            sources.append(
                DotEnvSettingsSource(
                    settings_cls,
                    env_file=env_path,
                    env_ignore_empty=True,
                    env_file_encoding="utf-8",
                )
            )
        if yaml_path.exists():
            sources.append(
                YamlConfigSettingsSource(
                    settings_cls,
                    yaml_file=yaml_path,
                    yaml_file_encoding="utf-8",
                )
            )
        return tuple(sources)

    def model_dump_pycti(self) -> dict[str, Any]:
        return self.model_dump(mode="json", context={"mode": "pycti"})
