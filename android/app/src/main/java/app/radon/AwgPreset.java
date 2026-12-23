package app.radon;

enum AwgPreset {
    CLASSIC("classic", "Классический", "6 пакетов по 10–50 Б · I1"),
    LIGHT("light", "Лёгкий", "3 пакета по 10–30 Б · I1"),
    RANDOM("random", "Без I1", "6 пакетов по 10–50 Б");

    final String id;
    final String title;
    final String detail;

    AwgPreset(String id, String title, String detail) {
        this.id = id;
        this.title = title;
        this.detail = detail;
    }

    static AwgPreset parse(String id) {
        for (var preset : values()) {
            if (preset.id.equals(id)) return preset;
        }
        return CLASSIC;
    }
}
