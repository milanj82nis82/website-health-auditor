    /**
     * Computes an overall 0-100 health score.
     *
     * @param array<string, mixed> $http
     * @param array<string, mixed> $ssl
     * @param array<string, bool>  $secHeaders
     * @param array<string, mixed> $seo
     */
    private function calculateScore(array $http, array $ssl, array $secHeaders, array $seo): int
    {
        $score = 0;

        if (($http['status_code'] ?? 0) === 200) {
            $score += 25;
        }
        if (($http['ttfb_ms'] ?? 9999) <= 600) {
            $score += 15;
        } elseif (($http['ttfb_ms'] ?? 9999) <= 1200) {
            $score += 8;
        }

        if (!empty($ssl['valid'])) {
            $score += ($ssl['days_remaining'] ?? 0) > 14 ? 20 : 10;
        }

        foreach ($secHeaders as $present) {
            if ($present) {
                $score += 4;
            }
        }

        if (!empty($seo['title'])) {
            $score += 8;
        }
        if (!empty($seo['meta_description'])) {
            $score += 7;
        }
        if (($seo['h1_count'] ?? 0) === 1) {
            $score += 5;
        }

        return min(100, $score);
    }

    private function scoreToGrade(int $score): string
    {
        return match (true) {
            $score >= 90 => 'A',
            $score >= 80 => 'B',
            $score >= 70 => 'C',
            $score >= 60 => 'D',
            default      => 'F',
        };
    }
}
