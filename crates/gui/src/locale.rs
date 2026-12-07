use winclean_core::{Category, RiskLevel};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    English,
    Spanish,
}

impl Locale {
    pub fn text(self, english: &'static str, spanish: &'static str) -> &'static str {
        match self {
            Self::English => english,
            Self::Spanish => spanish,
        }
    }

    pub fn bytes(self, bytes: u64) -> String {
        let label = winclean_core::format_bytes(bytes);
        match self {
            Self::English => label,
            Self::Spanish => label.replace('.', ","),
        }
    }

    pub fn category(self, category: Option<&Category>) -> &'static str {
        match category {
            None => self.text("All categories", "Todas las categorías"),
            Some(Category::Temp) => self.text("Temporary files", "Archivos temporales"),
            Some(Category::Updaters) => self.text("Updates", "Actualizaciones"),
            Some(Category::Gpu) => self.text("Graphics", "Gráficos"),
            Some(Category::Dev) => self.text("Development", "Desarrollo"),
        }
    }

    pub fn risk(self, risk: RiskLevel) -> &'static str {
        match risk {
            RiskLevel::Safe => self.text("Low risk", "Riesgo bajo"),
            RiskLevel::Caution => self.text("Caution", "Precaución"),
        }
    }

    pub fn rule<'a>(self, id: &str, name: &'a str) -> &'a str {
        if self == Self::English {
            return name;
        }
        match id {
            "user-temp" => "Archivos temporales del usuario",
            "squirrel-temp" => "Restos de instalación de Squirrel",
            "arduino-staging" => "Paquetes de instalación descargados por Arduino",
            "github-desktop-old" => "Versiones antiguas de GitHub Desktop",
            "postman-old" => "Versiones antiguas de Postman",
            "discord-old" => "Versiones antiguas de Discord",
            "directx-shader-cache" => "Caché de sombreadores de DirectX",
            "ua-connect-updater" => "Restos de actualización de UA Connect",
            "lm-studio-updater" => "Restos de actualización de LM Studio",
            "chromium-snapshots" => "Instantáneas de Chromium",
            "gradle-cache" => "Cachés de compilación y del Wrapper de Gradle",
            "maven-repo-cache" => "Caché del repositorio local de Maven",
            "nuget-cache" => "Cachés de paquetes NuGet",
            "go-modcache" => "Caché de módulos de Go",
            "npm-cache" => "Caché de descargas de npm",
            "pnpm-store" => "Paquetes sin referencias de pnpm",
            "unity-cache" => "Caché de paquetes y recursos de Unity",
            "playwright-browsers" => "Caché de navegadores de Playwright",
            "dart-pub-cache" => "Caché de Pub para Dart y Flutter",
            "generic-dev-caches" => "Cachés locales de herramientas y aplicaciones",
            _ => name,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_switches_ui_copy_without_reformatting_paths() {
        let path = r"C:\Users\Example\Cache";
        let label = |locale: Locale| format!("{} {path}", locale.text("Folder:", "Carpeta:"));
        assert_eq!(label(Locale::English), format!("Folder: {path}"));
        assert_eq!(label(Locale::Spanish), format!("Carpeta: {path}"));
        assert_eq!(Locale::English.bytes(1536), "1.5 KB");
        assert_eq!(Locale::Spanish.bytes(1536), "1,5 KB");
    }

    #[test]
    fn every_builtin_cache_group_has_a_spanish_label() {
        let catalog = winclean_core::RuleCatalog::default_catalog().unwrap();
        for rule in catalog.rules {
            assert_ne!(
                Locale::Spanish.rule(&rule.id, &rule.name),
                rule.name,
                "{}",
                rule.id
            );
        }
    }
}
