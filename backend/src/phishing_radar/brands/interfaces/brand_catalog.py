from abc import ABC, abstractmethod

from phishing_radar.brands.models.brand import Brand, BrandId


class BrandCatalog(ABC):
    """Lists the protected brands, with their official domain names and brand words."""

    @abstractmethod
    def find_all(self) -> list[Brand]: ...

    @abstractmethod
    def find_by_id(self, brand_id: BrandId) -> Brand | None: ...
