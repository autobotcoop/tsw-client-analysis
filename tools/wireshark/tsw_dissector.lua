-- ============================================================================
-- tsw_dissector.lua ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¾ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â Clean-Room Wireshark Lua Dissector for The Secret World
-- Target: TheSecretWorldDX11.exe (v1.15@562290, ASLR disabled, Base 0x00400000)
-- ============================================================================

-- Lua 5.1 / 5.2 / 5.3 / 5.4 compatible bitwise operations (no external require("bit") needed)
local bit_lib = bit or bit32
if not bit_lib then
    local ok, lua54_bit = pcall(load, [[
        return {
            band   = function(a, b) return (a & b) & 0xFFFFFFFF end,
            bxor   = function(a, b) return (a ~ b) & 0xFFFFFFFF end,
            rshift = function(a, n) return (a & 0xFFFFFFFF) >> n end,
        }
    ]])
    if ok and lua54_bit then
        bit_lib = lua54_bit()
    else
        bit_lib = {
            band = function(a, b)
                local res, p = 0, 1
                a, b = a % 4294967296, b % 4294967296
                while a > 0 and b > 0 do
                    if (a % 2 == 1) and (b % 2 == 1) then res = res + p end
                    a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
                end
                return res
            end,
            bxor = function(a, b)
                local res, p = 0, 1
                a, b = a % 4294967296, b % 4294967296
                while a > 0 or b > 0 do
                    if (a % 2) ~= (b % 2) then res = res + p end
                    a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
                end
                return res
            end,
            rshift = function(a, n)
                return math.floor((a % 4294967296) / (2 ^ n))
            end,
        }
    end
end
local bit = bit_lib
local tsw_proto = Proto("tsw", "The Secret World Game Protocol")

-- Method-name catalog generated from the exe analysis (tools/wireshark/make_catalog_lua.py).
-- Loaded from the same folder as this dissector; the dissector still works without it.
do
    local here = (debug.getinfo(1, "S").source:sub(2):match("(.*[\\/])")) or ""
    pcall(dofile, here .. "tsw_catalog.lua")
end
local function tsw_method_name(dest_type, method)
    local cat = TSW_CATALOG
    if not cat or not dest_type or not method then return nil end
    local t = cat.rpc[dest_type]
    return t and t[method] or nil
end

-- Spell names: LDB category 50210 of our own text extraction (tools/wireshark/make_spell_names.py; game text, local
-- only). The earlier tsw_ldb_strings.tsv is not used: most of its rows differ from this client's text (HISTORY.md line 1349)
tsw_proto.prefs.ldb_tsv_path  = Pref.string("Spell Names TSV Path",  "tsw_spell_names.tsv",      "Spell names, LDB category 50210 of our own text extraction (tools/wireshark/make_spell_names.py); lines: id<TAB>name")
tsw_proto.prefs.bct_csv_path  = Pref.string("BCT Actions CSV Path",  "tsw_bctgroup_actions.csv", "Path to tsw_bctgroup_actions.csv (one BCT action id and label per line, from the client's RDB)")
tsw_proto.prefs.pb_csv_path   = Pref.string("PassBlob CSV Path",     "tsw_passblob_opcodes.csv", "Path to tsw_passblob_opcodes.csv (one PassBlob class name and opcode per line, exe-backed)")
tsw_proto.prefs.verify_crc32  = Pref.bool("Verify IEEE 802.3 CRC32", true,                       "Compute and validate IEEE 802.3 CRC32 over bytes 8..end")

-- ============================================================================
-- 1. ProtoFields
-- ============================================================================
local f_frame_len       = ProtoField.uint32("tsw.frame_len",       "Frame Length (excl. self)", base.DEC)
local f_ctrl_header     = ProtoField.uint32("tsw.ctrl.header",     "Control Packet Header",     base.HEX)
local f_crc32           = ProtoField.uint32("tsw.crc32",           "IEEE 802.3 CRC32",          base.HEX)
local f_crc32_status    = ProtoField.string("tsw.crc32.status",    "CRC32 Verification")
local f_proto_len       = ProtoField.uint32("tsw.proto_len",       "RpcHeader Proto Length",    base.DEC)

local f_ctrl_opcode     = ProtoField.uint8("tsw.ctrl.opcode",      "Control Opcode",            base.HEX, {
    -- Confirmed in the client (0x896d10) and by traffic: ping/pong run in both directions.
    [0x00] = "Enable Compression (stateful zlib from here on)",
    [0x01] = "Ping (receiver answers with Pong)",
    [0x02] = "Pong (sender computes round-trip time)"
})

local f_ioz1_magic      = ProtoField.string("tsw.ioz1.magic",      "IOBuffer Magic")
local f_ioz1_uncomp_len = ProtoField.uint32("tsw.ioz1.uncomp_len", "Uncompressed Size (LE)",    base.DEC)

local f_rpc_caller_type = ProtoField.uint32("tsw.rpc.caller_type", "Caller Endpoint Type",      base.DEC)
local f_rpc_caller_inst = ProtoField.uint32("tsw.rpc.caller_inst", "Caller Endpoint Instance",  base.HEX)
local f_rpc_endp_type   = ProtoField.uint32("tsw.rpc.endp_type",   "Target Endpoint Type",      base.DEC)
local f_rpc_endp_inst   = ProtoField.uint32("tsw.rpc.endp_inst",   "Target Endpoint Instance",  base.HEX)
-- Method IDs are per interface (identified by the target endpoint type); see tsw.rpc.method_name.
local f_rpc_method      = ProtoField.uint32("tsw.rpc.method",      "RpcHeader.method_id",       base.DEC)
local f_rpc_method_name = ProtoField.string("tsw.rpc.method_name", "RPC Method")
local f_rpc_interface   = ProtoField.string("tsw.rpc.interface",   "RPC Interface")

-- GameCharAgent.Ping(uint32 i_nSequence), method 141 of GameCharAgent only (tsw_catalog.lua); the abbreviation is kept
local f_hb_counter      = ProtoField.uint32("tsw.heartbeat.seq",   "GameCharAgent.Ping i_nSequence", base.DEC)

-- Chat server (port 7001): IRC text, zlib-compressed both ways from the first byte (protocol/PROTOCOL.md)
local f_chat_line       = ProtoField.string("tsw.chat.line",       "Chat (IRC) Line")

local f_pb_len          = ProtoField.uint32("tsw.pb.len",          "PassBlob Length (payload-4)", base.DEC)
local f_pb_opcode       = ProtoField.uint32("tsw.pb.opcode",       "PassBlob Hash Opcode",      base.HEX)
local f_pb_class        = ProtoField.string("tsw.pb.class",        "PassBlob C++ Class")
local f_pb_target_type  = ProtoField.uint32("tsw.pb.target_type",  "Target Entity Type",        base.DEC, {
    [50000] = "Character / NPC (50000 / 0xC350)",
    [51320] = "Dynel (51320 / 0xC878)",
    [51322] = "Loot Bag (51322 / 0xC87A)"
})
local f_pb_target_inst  = ProtoField.uint32("tsw.pb.target_inst",  "Target Entity Instance",    base.HEX)
local f_pb_flag         = ProtoField.uint8("tsw.pb.flag",          "PassBlob Inner Flag",       base.HEX)
local f_pb_inner_len    = ProtoField.uint32("tsw.pb.inner_len",    "Inner Protobuf Length",     base.DEC)

-- Phase meanings are not known (protocol/PASSBLOB.md gives the phases' layouts only), so no names are shown
local f_bcc_phase       = ProtoField.uint8("tsw.bcc.phase",        "BCC Phase",                 base.HEX)
-- Command class names from protocol/bcc_commands.json (registrations 0x60fb60 / 0x9b8740)
local f_bcc_subcmd      = ProtoField.uint32("tsw.bcc.subcmd",      "BCC Command Class",         base.DEC, {
    [4] = "Magic:Attack (MagicCommand_c, 4)",
    [7] = "BccAction (BCCActionCommand_c, 7)"
})
local f_bcc_protolen    = ProtoField.uint32("tsw.bcc.protolen",    "CommandMessage ProtoLen",   base.DEC)
local f_bcc_action_id   = ProtoField.uint32("tsw.bcc.action_id",   "CommandMessage.bcc_action_id", base.DEC)
local f_bcc_action_name = ProtoField.string("tsw.bcc.action_name", "Resolved bctgroup Action")
local f_bcc_cq_client   = ProtoField.uint32("tsw.bcc.cq_client",   "commandqueue_client_id",    base.DEC)
local f_bcc_cq_server   = ProtoField.uint32("tsw.bcc.cq_server",   "commandqueue_server_id",    base.DEC)
local f_bcc_target      = ProtoField.string("tsw.bcc.target",      "CommandMessage Target")
local f_bcc_pad         = ProtoField.bytes("tsw.bcc.trailing_pad", "BCC Trailing Gap (4B)")
local f_bcc_spell_id    = ProtoField.uint32("tsw.bcc.spell_id",    "BCC Spell Template ID",     base.DEC)
local f_bcc_spell_name  = ProtoField.string("tsw.bcc.spell_name",  "Spell Name (LDB 50210)")

local f_scan_spell_id   = ProtoField.uint32("tsw.scan.spell_id",   "Scanned Nested Spell ID",   base.DEC)
local f_scan_spell_name = ProtoField.string("tsw.scan.spell_name", "Nested Spell Name (LDB 50210)")
-- Heuristic scans (no schema read): a float found in an AttackResultIIR AegisDamage entry, and a value found in the
-- ModifyShield message; their meaning is not verified
local f_scan_damage     = ProtoField.float("tsw.scan.damage",      "Heuristic Scan: AegisDamage Float")
local f_scan_shield_mod = ProtoField.int32("tsw.scan.shield_mod",  "Heuristic Scan: ModifyShield Value", base.DEC)

tsw_proto.fields = {
    f_frame_len, f_ctrl_header, f_crc32, f_crc32_status, f_proto_len,
    f_ctrl_opcode, f_ioz1_magic, f_ioz1_uncomp_len,
    f_rpc_caller_type, f_rpc_caller_inst, f_rpc_endp_type, f_rpc_endp_inst, f_rpc_method,
    f_rpc_method_name, f_rpc_interface,
    f_hb_counter, f_chat_line,
    f_pb_len, f_pb_opcode, f_pb_class, f_pb_target_type, f_pb_target_inst, f_pb_flag, f_pb_inner_len,
    f_bcc_phase, f_bcc_subcmd, f_bcc_protolen, f_bcc_action_id, f_bcc_action_name,
    f_bcc_cq_client, f_bcc_cq_server, f_bcc_target, f_bcc_pad, f_bcc_spell_id, f_bcc_spell_name,
    f_scan_spell_id, f_scan_spell_name, f_scan_damage, f_scan_shield_mod
}

-- Expert info (Wireshark Lua API: ProtoExpert.new, proto.experts, TreeItem:add_proto_expert_info)
local ef_crc_mismatch = ProtoExpert.new("tsw.expert.crc_mismatch", "TSW: CRC32 mismatch",
    expert.group.CHECKSUM, expert.severity.WARN)
local ef_framing_lost = ProtoExpert.new("tsw.expert.framing_lost",
    "TSW: framing lost: the bytes after the last frame are not a TSW frame header",
    expert.group.MALFORMED, expert.severity.WARN)
local ef_framing_none = ProtoExpert.new("tsw.expert.not_tsw_framing",
    "TSW: no TSW frame header at the start of this segment", expert.group.UNDECODED, expert.severity.NOTE)
local ef_caught_error = ProtoExpert.new("tsw.expert.caught_error", "TSW: decoding error caught",
    expert.group.MALFORMED, expert.severity.WARN)
local ef_zlib_gap = ProtoExpert.new("tsw.expert.zlib_gap",
    "TSW: zlib stream gap: a TCP segment is missing, the stream cannot be inflated from here on",
    expert.group.SEQUENCE, expert.severity.WARN)
local ef_chat_midstream = ProtoExpert.new("tsw.expert.chat_midstream",
    "TSW: chat stream began before the capture: its zlib stream cannot be inflated",
    expert.group.UNDECODED, expert.severity.NOTE)
tsw_proto.experts = { ef_crc_mismatch, ef_framing_lost, ef_framing_none, ef_caught_error, ef_zlib_gap,
    ef_chat_midstream }

-- pcall that reports a caught error as expert info on tree_item instead of dropping it silently
local function pcall_expert(tree_item, context, fn)
    local ok, result = pcall(fn)
    if not ok and tree_item then
        tree_item:add_proto_expert_info(ef_caught_error,
            "TSW: decoding error caught (" .. context .. "): " .. tostring(result))
    end
    return ok, result
end

-- ============================================================================
-- 2. IEEE 802.3 CRC32 (Reflected Polynomial 0xEDB88320)
-- ============================================================================
local crc32_table = {}
for i = 0, 255 do
    local c = i
    for _ = 1, 8 do
        if bit.band(c, 1) ~= 0 then
            c = bit.bxor(bit.rshift(c, 1), 0xEDB88320)
        else
            c = bit.rshift(c, 1)
        end
    end
    crc32_table[i] = c
end


local function compute_crc32_tvb(tvb, offset, length)

    local crc = 0xFFFFFFFF

    local raw = tvb:raw(offset, length)

    for i = 1, #raw do

        local b = string.byte(raw, i)

        local idx = bit.band(bit.bxor(crc, b), 0xFF)

        crc = bit.bxor(bit.rshift(crc, 8), crc32_table[idx])

    end

    crc = bit.bxor(crc, 0xFFFFFFFF)

    if crc < 0 then crc = crc + 4294967296 end

    return crc

end


-- ============================================================================
-- 3. Lookup Tables & Dynamic Startup File Loaders
-- ============================================================================
-- Action id -> label, filled at start-up from tsw_bctgroup_actions.csv. The embedded copy was removed (claims audit,
-- HISTORY.md lines 1353-1354): every one of its entries was overwritten by the CSV, and alone it was an older subset
local bctgroup_actions = {
}

-- PassBlob class names found nowhere in the client (185, HISTORY.md "The user's `tsw_passblob_opcodes.csv`: 496 of its 681 class names reproduced") removed 2026-11-22; the rest are exe-backed
local passblob_classes = {
    [0xE104FC6D] = "AttackResultIIR",
    [0x34C0B9A2] = "CombatLogIIR",
    [0x54C02089] = "CombatReactiveIIR_c",
    [0xBD9CE76F] = "ModifyShieldIIR",
    [0xDA7B49F5] = "RegenIIR",
    [0x4A6E5C8F] = "NPCInCombatUpdateIIR",
    [0x737A6DF9] = "FullPlayerCharacterIIR",
    [0x1745EF6C] = "ThreatLevelIIR_c",
    [0x8A01E5A1] = "HateListUpdateIIR",
    [0x642CD3D6] = "BehaviorControlCenterIIR_c",
    [0xE3784800] = "ChainSpellIIR_t",
    [0x0EED7068] = "ChainKillIIR_t",
    [0x45675F8F] = "GroundEffectIIR_t",
    [0xCE30BE4E] = "AreaFormulaIIR_t",
    [0x6B87E316] = "MagicBuffIIR_c",
    [0xF096251E] = "LootBagFullUpdateIIR_c",
    [0xF331274B] = "LootAddItemsIIR",
    [0x70010162] = "LootRemoveItemsIIR_c",
    [0x6AC7B325] = "LootDeleteItemsIIR",
    [0x51BEF2CB] = "LootUpdateAllowedLootersIIR",
    [0xE9EB9694] = "LootSpecialLootUpdateIIR_c",
    [0x8ACD1AC8] = "LootCharNeedGreedUpdateIIR_c",
    [0x1E2E0139] = "NewAllowedLooterIIR_c",
    [0x26D0EDD5] = "MasterLooterOpenIIR_c",
    [0xD06568C8] = "NewCurrentLooterIIR_c",
    [0x63268258] = "QuestFullUpdateIIR",
    [0x504B7924] = "MainQuestUpdateIIR_c",
    [0xF848501D] = "QuestGoalIIR",
    [0xB4D46A38] = "QuestRewardUpdateIIR",
    [0x80138D7B] = "QuestRewardSelectionIIR_c",
    [0x196BF327] = "QuestUpdateIIR",
    [0x9CC129C5] = "QuestCooldownIIR",
    [0x663F2472] = "JournalUpdateIIR",
    [0x828E35F0] = "CoreCharacterFullUpdateIIR",
    [0xFA015807] = "SimpleCharFullUpdateIIR_t",
    [0xBE8FA878] = "CoreFullPlayerCharacterIIR",
    [0x864CFEF8] = "CharInPlayIIR_t",
    [0x6D314743] = "NewLevelIIR_t",
    [0x6B0AEC58] = "LockedToChangedIIR_t",
    [0x6B6FD368] = "CharacterActionIIR_t",
    [0x0D155695] = "LookAtIIR_t",
    [0xD558FF16] = "SkillIIR_t",
    [0xA8BBEB7F] = "ComboBookIIR_c",
    [0xBADF5A4B] = "SetMorphValueIIR_c",
    [0xADCE0CDA] = "SetNameIIR_t",
    [0xF7BF33DC] = "ClonedFeatsIIR_c",
    [0x96B8DC59] = "StatUpdateIIR_c",
    [0xF98E10B3] = "StatIIR_t",
    [0x09012E82] = "FloatStatIIR",
    [0xA2F53610] = "Int32StatIIR",
    [0xC415E6ED] = "StringStatIIR",
    [0xBF12AA7C] = "GMStatIIR_c",
    [0x61DF2076] = "StatStatisticIIR",
    [0x2122A393] = "StatisticRequestIIR",
    [0xA74D2814] = "UpdateInventoryIIR_t",
    [0x2A8A1B49] = "MoveInventoryItemIIR_t",
    [0x72491DE9] = "DeleteItemIIR_t",
    [0xC5B50562] = "ItemStatUpdateIIR",
    [0x0BA1C1CB] = "BankIIR_t",
    [0x6BA10936] = "SpellBookIIR_t",
    [0x9BB211BD] = "EffectPackageIIR",
    [0x04B80B24] = "SetPosIIR_c",
    [0x96C46740] = "MoveTaskIIR_c",
    [0xD751EBB4] = "StopIIR_c",
    [0x4517AA81] = "CharDCMoveIIR_t",
    [0xAFE243E6] = "ServerPosDebugInfoIIR_c",
    [0x16294E79] = "GameCodeDynelFullUpdateIIR",
    [0x66AEDD50] = "SimpleDynelFullUpdateIIR_c",
    [0x30536411] = "UpdateSimpleDynelIIR_c",
    [0x6BD56736] = "DestructibleFullUpdateIIR_c",
    [0x33A56FB0] = "DoorFullUpdateIIR_c",
    [0x0D80E7C9] = "TombStoneFullUpdateIIR_c",
    [0xE7F4F8F8] = "SimpleDynelVisualChangeIIR_c",
    [0x1FD6412B] = "ClimbingDynelFullUpdateIIR_c",
    [0xD6C1F0CC] = "SetShadowCoverageIIR_c",
    [0x1F4CB0F7] = "PetIIR_c",
    [0x0DF44B73] = "AddToGroupIIR_c",
    [0xE4FF0C85] = "RemoveFromGroupIIR_c",
    [0xE6C3CCEF] = "ScriptTextIIR_t",
    [0xA36D3B74] = "ScryScriptIIR_c",
    [0x884E405A] = "LuaIIR",
    [0x55ACD7D1] = "ScryLuaIIR",
    [0x6A745BCC] = "KnubotBaseIIR",
    [0xBB85D501] = "KnubotAnswerListIIR",
    [0x07CD7336] = "KnubotAppendTextIIR",
    [0x5ED6CDEB] = "KnubotOpenChatWindowIIR",
    [0x78E103C7] = "KnubotCloseChatWindowIIR",
    [0x714BC8FF] = "KnubotAnswerIIR",
    [0xC0AD769B] = "KnubotStartTradeIIR",
    [0xB7EDF596] = "KnubotFinishTradeIIR",
    [0x444A6CD8] = "ToolMessageIIR_t",
    [0x3188C31B] = "ToolMessageInternalIIR_t",
    [0x09F159E4] = "RequestDebugInfoIIR_c",
    [0x9F2C283B] = "NPCDebugManagerIIR_c",
    [0x8753247D] = "ThreatMeterDataIIR_c",
    [0xEE7F5776] = "PlayfieldDebugManagerIIR_c",
    [0xAC1383D3] = "HiveDebugIIR_c",
    [0x52076086] = "IIRDebugView",
    [0x9D5F1DDC] = "IIRStatListViewItem",
    [0x5D7884EE] = "n3PlayfieldFullUpdateIIR_t",
    [0x5D85BFC7] = "PlayfieldFIIR_t",
    [0x4F57DC08] = "GameTimeIIR_t",
    [0xE0B51102] = "ChatTextIIR_t",
    [0x8D5A8B6B] = "FormatFeedbackIIR_t",
    [0x356184B3] = "UpdateClientVisualIIR_t",
    [0x78BB8C2E] = "TeleportFailedIIR_c",
    [0x10D27BC0] = "IntendedTeleportIIR_c",
    [0x04B82B2D] = "n3ToClientQuitIIR_t",
    [0x66180B20] = "n3ToClientFadeIIR_t",
    [0x5A32F0D7] = "n3TeleportIIR_t",
    [0xDD9BF66A] = "TimeScaleIIR_t",
    [0x87A3B396] = "n3ToServerUnBlockIIR_t",
    [0x1C4528A7] = "FanaticIIR_t",
    [0xEE4AA85C] = "FanaticCommandIIR_t",
    [0x45ECFD79] = "FlushRDBCachesIIR_c",
    [0x3C5DDB2A] = "MassivePvpScoreIIR_c",
    [0x156687CC] = "MassivePvPDamageLocationIIR_c",
    [0x7057225B] = "PVPDropItemIIR_t",
    [0xAF084AA6] = "ConstructionMenuIIR_c",
    [0x8AD083D9] = "ConstructionOrderIIR_c",
    [0x06EC1255] = "CoreClaimIIR",
    [0x7A4943AB] = "CorePendingRewardIIR",
    [0xAAAC3717] = "ActionHolder_t",
    [0xE4B80A5A] = "CoreGameActionContainer",
    [0xF508F4C1] = "GameActionListIIR_t",
    [0x84534D3E] = "NPCMapIndicatorIIR",
    [0xCB24DB1B] = "ProtoFullCharacterIIR_TagTimestamp",
    [0xAA47C980] = "ProtoFullCharacterIIR",
    [0x5583C20C] = "ProtoSimpleDynelIIR",
    [0xF810A79B] = "ProtoLootBagIIR_SpecialLootOwnerEntry",
    [0x6862F2DA] = "ProtoLootBagIIR",
    [0x875ECFCC] = "JournalUpdateIIRProto_DeletedQuestType",
    [0x9146DC8A] = "JournalUpdateIIRProto_DeletedQuestListType",
    [0x94B64905] = "JournalUpdateIIRProto_AddedQuestType",
    [0xC75D1143] = "JournalUpdateIIRProto_AddedQuestListType",
    [0x8BAFB6CC] = "JournalUpdateIIRProto_AddedMainQuestType",
    [0xDEBCAC96] = "JournalUpdateIIRProto",
    [0x0EF7CB79] = "LootAddItemsIIRProto_AddedLootItem",
    [0x7507895D] = "LootAddItemsIIRProto",
    [0x473DF49A] = "ProtoItemStatUpdateIIR",
    [0x3CE3FA1C] = "ProtoMoveInventoryItemIIR",
    [0x6F9E4A2C] = "ProtoDeleteItemIIR",
    [0x06B5B509] = "ProtoGameCodeDynelIIR_RunningEffects",
    [0x07A8BE59] = "ProtoGameCodeDynelIIR",
    [0x758A1290] = "QuestRewardUpdateIIRProto",
    [0x05E16A33] = "ProtoScryScriptIIR_Variable",
    [0x67251EC8] = "ProtoScryScriptIIR",
    [0x3FB0B4A5] = "ProtoCoreCharacterIIR_CharacterStats",
    [0xF3CFB5C8] = "ProtoCoreCharacterIIR_CharacterBcc",
    [0x3BB3CAEF] = "ProtoCoreCharacterIIR_PlayerStats",
    [0xDD7C872D] = "ProtoCoreCharacterIIR_NpcStats",
    [0x3AD379B3] = "ProtoCoreCharacterIIR_InventoryEntry_GemSlot",
    [0x27A68225] = "ProtoCoreCharacterIIR_InventoryEntry",
    [0xB00B3E90] = "ProtoCoreCharacterIIR",
    [0x37D02BE3] = "AttackResultIIRProto_RedirectDamageEntry",
    [0xFF87C218] = "AttackResultIIRProto_AegisDamage",
    [0xE76D70E9] = "AttackResultIIRProto_AttackResult",
    [0x6511D109] = "AttackResultIIRProto_AttackResultEntry",
    [0xE555997B] = "AttackResultIIRProto",
    [0x55623FB9] = "ModifyShieldIIRProto",
    [0x68A48257] = "ProtoNPCInCombatUpdateIIR",
    [0x33E84506] = "ProtoNPCMapIndicatorIIR",
    [0x71F7B338] = "AddSkillGameAction",
    [0xBF61D900] = "AddSnareGameAction",
    [0x311F463D] = "AreaKnockawayGameAction",
    [0xB64F2C0A] = "KnockawayGameAction",
    [0x5E66CC2D] = "AOERadiusModificationGameAction",
    [0xC6832599] = "LineAOERadiusModificationGameAction",
    [0x6F2B3A39] = "AttractorMeshGameAction",
    [0x70A9B135] = "BCCCastSpellOnGroundGameAction",
    [0xB476DE00] = "CastingLevelModifierGameAction",
    [0xC3D9C3EB] = "CatMeshGameAction",
    [0x2468F78A] = "ChangeHitPercentGameAction",
    [0x3EA5E19E] = "ChangeLineHitPercentGameAction",
    [0x1D320763] = "ChangeModifyPercentGameAction",
    [0x0E4FABF7] = "ChangeRecastTimeGameAction",
    [0x288C960B] = "ChangeLineRecastTimeGameAction",
    [0x9D6A73FE] = "CharmedGameAction",
    [0xC0F7BCE1] = "ClearFlagGameAction",
    [0x1F8D4749] = "ClientStartBCCActionGameAction",
    [0x3D3D92F5] = "CoreSetSpellLineStatGameAction",
    [0x961CAC61] = "CoreSetSpellStatGameAction",
    [0xA86A9110] = "CoreSpellLineStatModifierGameAction",
    [0xEB16A296] = "DisarmGameAction",
    [0xC640FCCB] = "DispellGameAction",
    [0xBEB2524A] = "EnableShieldTauntGameAction",
    [0x62550A6B] = "ExecuteBccActionGameAction",
    [0x9BD84817] = "FearedGameAction",
    [0x33971A4D] = "FeedbackGameAction",
    [0x6D29E6E5] = "InterpolatedModifyGameAction",
    [0x4826676D] = "LayeredVisualLocationGameAction",
    [0xCB68A5CC] = "LockMetalineGameAction",
    [0x086C07D9] = "LockSpellLineGameAction",
    [0x0B64D314] = "ModifyBasedOnStatGameAction",
    [0xFB6D1BAA] = "ModifyGameActionGameAction",
    [0xDAC9F1BF] = "ModifySkillGameAction",
    [0xE14136BD] = "ModifySpellRemainingTimeGameAction",
    [0xC47D81F1] = "PermanentModifySkillGameAction",
    [0xA9D4B264] = "PolyMorphGameAction",
    [0x43E3BDC6] = "RefreshAirSupplyGameAction",
    [0x8B629D6D] = "RegisterTemplateSetGameAction",
    [0xFE5E7ACC] = "RemoveSpellGameAction",
    [0x0E186F6A] = "RootGameAction",
    [0x8DE17236] = "SetFlagGameAction",
    [0x0C7DFA41] = "SetSpellLineRecastTimeGameAction",
    [0x62D79B2D] = "SetSpellRecastTimeGameAction",
    [0x09D9F71E] = "SetStatGameAction",
    [0xEBAB41FD] = "StatMultiplierGameAction",
    [0x12152DEC] = "StopScryScriptGameAction",
    [0x49530942] = "StunGameAction",
    [0xB71C98DE] = "TargetSpellLineStatModifierGameAction",
    [0x0DC3AF4A] = "TargetSpellStatModifierGameAction",
    [0x589E51D1] = "TeamFormulaGameAction",
    [0x00E3CC53] = "TeamPropagatedBuffGameAction",
    [0x6498D495] = "TempChangeSkillGameAction",
    [0xF09F3B5A] = "UpgradeComboGameAction",
    [0x64ADADDD] = "VisualLocationGameAction",
    [0xEB9E5ADC] = "SneakGameAction",
    [0xE9F6B689] = "CoreClearGhostingGameAction",
    [0x25EC4C85] = "CoreStartSprintGameAction",
    [0xAE22619B] = "StartEffectGameAction",
    [0xED8FAAF6] = "AddLayeredSkinnedMeshGameAction",
    [0x74C25FA4] = "AddSkinnedMeshGameAction",
    [0xE101FBCA] = "CameraRollGameAction",
    [0x49520A69] = "CameraShakeGameAction",
    [0xBC5253CA] = "CinematicCameraGameAction",
    [0x9604D54A] = "DisableMinigamesGameAction",
    [0xCE96BC04] = "EnterSiegeTargetingGameAction",
    [0xC519EB03] = "PlayActionAnimGameAction",
    [0x8F26BACC] = "SetBaseAnimGameAction",
    [0x13A54BE9] = "SetCatMeshGameAction",
    [0xF0A228C0] = "SetIdleBaseAnimGameAction",
    [0x4845A653] = "SetMorphValueGameAction",
    [0xF09753A4] = "SetNewTextEffectGameAction",
    [0x16E40A6E] = "StartClientSideScryScriptGameAction",
    [0x58AFC641] = "StartParticleEffectGameAction",
    [0xCBCB8772] = "StartParticleEffectOnEquippedItemGameAction",
    [0x12248140] = "StartParticleEffectOnHeadGameAction",
    [0x6FF6497B] = "StopEffectGameAction",
    [0x138DCE21] = "StopParticleEffectGameAction",
    [0x9D08203B] = "AddLooksPackageGameAction",
    [0xA31661CA] = "DynelOutlineGameAction",
    [0x394545C8] = "EnableDefensiveStanceGameAction",
    [0xB83622AA] = "DisableWeaponCycleGameAction",
    [0x1013032C] = "HideActiveWeaponGameAction",
    [0x401ECFAC] = "MapInputActionGameAction",
    [0x180D8B96] = "DisableMouseMoveGameAction",
    [0xCAD9F142] = "ModifyGameAction",
    [0x5A9A9A00] = "ExitWithErrorScriptCommand_c",
    [0xE7609286] = "ScriptCommandBase_t",
    [0x615B0E9A] = "OnEventScriptCommand_t",
    [0x9A7E6DFF] = "RunScriptScriptCommand_t",
    [0xB441DF53] = "StartScriptCommand_t",
    [0xE3DEC6E9] = "ScriptCommandEventProxy_t",
    [0x93C9F2FE] = "IsCharacterInPlayfieldScriptCommand",
    [0x8D8257CD] = "RemoveBuffScriptCommand_c",
    [0xD270B27C] = "SetEffectTargetScriptCommand",
    [0xF7EC0DC3] = "IfScriptCommand",
    [0xC2D87F3F] = "TerminateScriptCommand",
    [0x813FFA69] = "SplitStringToStringTableScriptCommand",
    [0xA1D2682F] = "WaitNSecondsScriptCommand_t",
    [0xA549768F] = "TestReportScriptCommand_t",
    [0xD052C9F0] = "SwitchScriptCommand_c",
    [0x170ACC15] = "StartComplexTestScriptCommand_t",
    [0x35F84566] = "SetStringVariableScriptCommand_t",
    [0xFFDA724D] = "SetStringTableEntryScriptCommand_c",
    [0xEE194E78] = "SetObjectVariableScriptCommand_t",
    [0xCF303C7A] = "SetObjectListVariableScriptCommand_t",
    [0xB2BFD9F0] = "SetObjectArrayVariableScriptCommand_c",
    [0xF7B001EA] = "SetObjectArrayEntryScriptCommand_c",
    [0x4FECA79D] = "SetIntegerVariableScriptCommand_t",
    [0x3211A5CF] = "SetIntegerArrayEntryScriptCommand_c",
    [0x6266753F] = "SetFloatVariableScriptCommand_t",
    [0xB02E04D4] = "SetDistributedValueScriptCommand_c",
    [0x44877C18] = "SetBoolScriptcommand_c",
    [0x0269E629] = "RemoveFromListScriptCommand_t",
    [0x2A619CD0] = "RandomBranchScriptCommand_t",
    [0xFFA7478D] = "PruneListScriptCommand_t",
    [0xF79B3F08] = "LuaScriptCommand",
    [0x7D6BB13A] = "JoinScriptCommand_c",
    [0xA87BFFC6] = "IsSameObjectScriptCommand_t",
    [0xA0FA0864] = "IsInSubStateScriptCommand_c",
    [0xA2C2AEE8] = "IsInListScriptCommand_t",
    [0x1F54498A] = "IncrementVariableScriptCommand_t",
    [0x225D40D9] = "GetStringTableEntryScriptCommand_c",
    [0x1A32D076] = "GetObjectArrayEntryScriptCommand_c",
    [0x5FE8A8C3] = "GetIntegerArrayEntryScriptCommand_c",
    [0x0FC3EF46] = "GetFromListScriptCommand_c",
    [0xD2B0D360] = "GetDistributedValueScriptCommand_c",
    [0x78055EA2] = "ForkScriptCommand_c",
    [0x906896E2] = "ForEachObjectArrayEntryScriptCommand_c",
    [0xBD84A739] = "FanaticCommandScriptCommand_c",
    [0xABA3EED7] = "ExitScriptCommand_t",
    [0x2441F34E] = "EndComplexTestScriptCommand_t",
    [0x7AEFE6DA] = "EnableChatScriptCommand_t",
    [0x7F2966B4] = "DestroyGUIScriptCommand_t",
    [0x9BA8BD7E] = "dbPrintfScriptCommand_t",
    [0x5CC9AF76] = "CreateGUIScriptCommand_t",
    [0x2D81300A] = "ClearListScriptCommand_t",
    [0x949ACDB2] = "CheckBoolScriptcommand_c",
    [0x08DFC834] = "CacheResourceScriptCommand_c",
    [0x800CDD16] = "BreakScriptCommand_t",
    [0x98930745] = "ForEachStringTableEntryScriptCommand_c",
    [0xB06BAFD7] = "ForEachIntegerArrayEntryScriptCommand_c",
    [0xD44C6434] = "ForNTimesScriptCommand_t",
    [0xF0ABF44B] = "ForEachScriptCommand_t",
    [0x02C192FB] = "AddToListScriptCommand_t",
    [0xEAEB0FBE] = "FindPointScriptCommand_t",
    [0x85080139] = "SendMessageInternalScriptCommand_t",
    [0x9F1B52B6] = "SendMessageScriptCommand_t",
    [0x6C7BAE73] = "FindCharByNameScriptCommand_c",
    [0xE9CE6EDD] = "IsAPlayerScriptCommand_t",
    [0x236C464B] = "IsAnNPCScriptCommand_t",
    [0x3210C7D2] = "IsAliveScriptCommand_t",
    [0x9B9680C5] = "GetMorphValueScriptCommand_c",
    [0x59881925] = "GetAllMorphValuesScriptCommand_c",
    [0xDE684F5F] = "SetStatScriptCommand_t",
    [0xE562D939] = "SetMorphValueScriptCommand_c",
    [0x82EE0289] = "PlayActionAnimScriptCommand_c",
    [0xC379B7E3] = "IsNicknameLegalScriptCommand_c",
    [0x55925069] = "IsMorphValueNameLegalScriptCommand_c",
    [0x149EE5C2] = "IsInStateScriptCommand_c",
    [0x90238FEB] = "GetStatScriptCommand_t",
    [0x23E7A64D] = "StopEffectPackageScriptCommand",
    [0xA86C166D] = "StartEffectPackageScriptCommand",
    [0xB288A860] = "SetBaseAnimScriptCommand_c",
    [0xEC0F45F8] = "GetDistanceBetweenScriptCommand_t",
    [0x587A2339] = "TrackScriptCommand_c",
    [0x01505661] = "StatCheckScriptCommand_t",
    [0xDDCF3ADC] = "StatCheckIntervalScriptCommand_t",
    [0x9D8A5437] = "FindSensorVolumeScriptCommand_c",
    [0x03957E0B] = "StartParticleEffectScriptCommand_c",
    [0x35532E9F] = "BCCEmoteScriptCommand_t",
    [0x3DFE9AF1] = "MessageBoxScriptCommand_t",
    [0x3D1809D0] = "TurnCharacterToWorldPositionScriptCommand_c",
    [0xF55DBF38] = "TurnCharacterScriptCommand_c",
    [0x688449C8] = "OptionsBoxScriptCommand_t",
    [0xF113E4B3] = "IsAClientScriptCommand_t",
    [0x38B8FD5B] = "OpenUrlScriptCommand",
    [0x98771E23] = "ClientMoveToPosScriptCommand",
    [0xF390A075] = "ClientMoveToStaticPointScriptCommand",
    [0x3BA500E9] = "RegisterTellHookScriptCommand",
    [0x7586E5C5] = "SpawnClientNPCScriptCommand",
    [0x12CE617B] = "SetPersistentIntegerScriptCommand",
    [0x152DE4D2] = "FindPersistentIntegerScriptCommand",
    [0x321A3D1F] = "GetLDBStringScriptCommand_c",
    [0x4B01C393] = "ClientBCCActionScriptCommand",
    [0x38B7B91D] = "TagCharacterForCinematicScriptCommand",
    [0xD9BDE7E9] = "ControlCharacterScriptCommand_t",
    [0xAB3B3DA6] = "ShowFIFOMessageScriptCommand_c",
    [0x5C16D8CF] = "ShowSubtitleScriptCommand_c",
    [0x0039A232] = "LookAtScriptCommand_c",
    [0x4A52168B] = "SetGUIWidgetTextScriptCommand_t",
    [0x1D131C11] = "SetGUIWidgetEnabledScriptCommand_t",
    [0x4F726782] = "SetGUIObjectReferenceScriptCommand_t",
    [0xEF226747] = "SetButtonStateScriptCommand_c",
    [0x329A519E] = "GUIExistsScriptCommand_t",
    [0x4F68B37F] = "GetGUIWidgetTextScriptCommand_t",
    [0xC283C4A9] = "FadeWindowScriptCommand_t",
    [0x295CFDBA] = "SetMusicParameterScriptCommand",
    [0x7F5BB9D0] = "StopMusicCueScriptCommand",
    [0xBEBB89DE] = "PlayMusicCueScriptCommand",
    [0x0AC19D7E] = "SetSoundEventPropertyScriptCommand",
    [0x312D2FE4] = "SetSoundEventParameterScriptCommand",
    [0x76615873] = "StopSoundEventScriptCommand",
    [0x5D0D5D01] = "PlaySoundEventScriptCommand",
    [0xD9706228] = "StopSoundScriptCommand_t",
    [0x768A8509] = "SignalAudioEventScriptCommand_t",
    [0x991EC019] = "SetSoundParameterScriptCommand_t",
    [0x76CE0CDB] = "SetEAXScriptCommand_t",
    [0x944395D7] = "PlayVoiceScriptCommand_t",
    [0x73364710] = "PlayStockphraseAsSubtitleScriptCommand_t",
    [0xA9EF585A] = "PlaySoundScriptCommand_t",
    [0xCA5439DC] = "PauseSoundScriptCommand_t",
    [0x79112202] = "IsSoundSystemOnScriptCommand_t",
    [0x5BFA4FD1] = "IsPlayingScriptCommand_t",
    [0x75EFD971] = "UseNormalCameraScriptCommand_c",
    [0x777A8A4C] = "SetCameraTargetScriptCommand_c",
    [0x092A8B47] = "ChangeFOVScriptCommand_c",
    [0x2A657DFE] = "CameraTrackScriptCommand_c",
    [0xDCDCAD7A] = "CameraPathScriptCommand_c",
    [0x2C93E76C] = "ActivateExplosionCameraEffectScriptcommand_c",
    [0x758DEFCC] = "ActivateBobbingCameraEffectScriptcommand_c",
    [0x3EF4752E] = "FanaticSetRegionScriptCommand_c",
    [0x6BBC3415] = "FanaticSetFactionCommand_c",
    [0xC7BF9F09] = "FanaticGetFactionCommand_c",
    [0x075556D9] = "GetTargetScriptCommand",
    [0x587B9E72] = "MoveWaypointScriptCommand_c",
    [0x2A1F6758] = "DeleteWaypointScriptCommand_c",
    [0xA2D020E7] = "CreateWaypointScriptCommand_c",
    [0x8BE711D7] = "FadeGameWindowScriptCommand_t",
    [0x2CDEE9B4] = "SetCinematicViewEnabledScriptCommand_t",
    [0x1A1F2EDB] = "TraceScriptCommand",
    [0xF1524D43] = "GameActionCommand",
    [0xDCCAB257] = "BCCActionCommand_c",
    [0x3A9BF9E2] = "RunGameActionScriptCommand_t",
    [0xFCF5B716] = "ASCharacterCreation",
    [0x90F89881] = "ASPlayerDeath",
    [0x3183329A] = "ASRespawnPoint",
    [0x4149CBC0] = "ASRadioButtonsDialog",
    [0x15FF5710] = "ASPuzzle",
    [0x2C7E2C3E] = "ASAccountManagement",
    [0xD085EB61] = "ASCharacterData",
    [0x2A38371E] = "ASDimensionData",
    [0xE04C837D] = "ASInventoryItem",
    [0x3836ECA6] = "ASACGItem",
    [0xD68EEB17] = "ASCharacter",
    [0xC1E86CEF] = "ASBuffData",
    [0x0EBFF42A] = "ASDialogue",
    [0x73A36D36] = "ASRect",
    [0x00B2AC7E] = "ASPoint",
    [0x000E2FCE] = "ASDynel",
    [0xFDDEE915] = "ASFeatInterface",
    [0xB38ABA5F] = "ASFeatInterfaceData",
    [0x04967EC9] = "ASFormat",
    [0xBF221A6F] = "ASLDBFormat",
    [0xE0BC04E0] = "ASProjectFeatInterface",
    [0xCC5ED5AB] = "ASCharacterPointRowData",
    [0xEEEC6EE1] = "ASProjectSpell",
    [0x7CCC2BB9] = "ASMovementBlocker",
    [0x1A890714] = "ASSkills",
    [0xA33566BB] = "ASTooltipData",
    [0xF96AE5CC] = "ASTooltipDataProvider",
    [0xA1EF4785] = "ASCraftingInterface",
    [0xBF997E96] = "ASBrowser",
    [0x8A738B76] = "ASNametags",
    [0x96E84BBA] = "ASVicinitySystem",
    [0xBF7A2B8C] = "ASGearManager",
    [0x931059DE] = "ASGearDataItem",
    [0x361A5E7F] = "ASGearDataAbility",
    [0x730B782B] = "ASGearData",
    [0x84F72FD1] = "ASShopInterface",
    [0x73A0DA48] = "ASLore",
    [0xF8DF69E4] = "ASItemPrice",
    [0xA64067F2] = "ASTradepost",
    [0xEBB4AD41] = "ASTradepostSearchResultData",
    [0xE6CE3304] = "ASTradepostSearchData",
    [0x1C0BD053] = "ASMailData",
    [0xFFF9FF2A] = "ASClaim",
    [0xBEC7B6A7] = "ASClaimItemData",
    [0x51C48094] = "ASPendingReward",
    [0x86D72E11] = "ASPendingRewardItemData",
    [0xAABB3EA7] = "ASLookingForGroup",
    [0x6190CF96] = "ASCharacterLFG",
    [0x3A51B518] = "ASFacebook",
    [0x92D59D03] = "ASFriends",
    [0xA978AD10] = "ASFriendIgnoredInfo",
    [0x113A0FB1] = "ASFriendGuildInfo",
    [0x4859323E] = "ASFriendInfo",
    [0x7D4C4F2C] = "ASPvPScoreboard",
    [0x6C7ACA77] = "ASPvPScoreboardPlayerData",
    [0xB82973F1] = "ASNeedGreed",
    [0xCECFA0A3] = "ASGuildLog",
    [0x3C1A658F] = "ASGuildLogEntry",
    [0x36B67D77] = "ASScenarioInterface",
    [0xEE758DE2] = "ASScenario",
    [0x41870C84] = "ASTextGameLoader",
    [0x85DEC409] = "ASTextGameEvent",
    [0x3E25C58C] = "ASTextGameRoom",
    [0xE0D7C111] = "ASTextGame",
    [0x9F6E2286] = "ASScryWidgets",
    [0x87BD2BF3] = "ASGroupFinder",
    [0x09C82634] = "ASPlayfield",
    [0xEF0A7E6A] = "ASProjectUtils",
    [0x73A35EDC] = "ASRaid",
    [0x73A455AF] = "ASTeam",
    [0x3FA5E4CF] = "ASGroupElement",
    [0x59C22F5A] = "ASTargetingInterface",
    [0xB1AAA7AF] = "ASClientServerPerfTracker",
    [0x00DD5816] = "ASSpell",
    [0x23C7C0E0] = "ASSpellData",
    [0x0845F698] = "ASShortcut",
    [0xF0D94E62] = "ASShortcutData",
    [0x004FAEB8] = "ASInput",
    [0x739CA6AA] = "ASChat",
    [0xFEB049F7] = "ASCamera",
    [0x9D073752] = "ASGUIModuleIF",
    [0x003692E1] = "ASGuild",
    [0xD5029CDB] = "ASGuildMember",
    [0xC69460E0] = "ASDistributedValue",
    [0xFF821BC4] = "ASWeakPtr",
    [0xCB77A7CE] = "ASLootbag",
    [0x085BDE60] = "ASResource",
    [0x17AA8AA3] = "ASQuests",
    [0xD213F991] = "ASQuestGiver",
    [0x0F08FB03] = "ASQuestGoal",
    [0x0F0EB175] = "ASQuestTask",
    [0x00C36FD0] = "ASQuest",
    [0x72240268] = "ASComputerPuzzleIF",
    [0x2DFEB86C] = "ASPlayerTags",
    [0x142D7784] = "ASLoreNodeLink",
    [0xA7BF986A] = "ASLoreNode",
    [0xF2EC5826] = "ASWaypointInterface",
    [0x89C2249D] = "ASWaypointData",
    [0x106D995C] = "ASSkillWheel",
    [0xFA16A2D9] = "ASSkillTemplate",
    [0xAF6F4D81] = "e_Type_GC_GameAction_ModifyGameAction", -- [GameAction_Server_Client]
    [0x0B910833] = "CharacterActionIIR", -- [IIR_Character_&_Stats]
    [0x107E921F] = "AutoToggleCombatIIR_c", -- [IIR_Combat_&_Spells]
    [0xB4D73EB4] = "CoreRegenIIR", -- [IIR_General_PassBlob]
    [0xFA3652D5] = "FlushRDBCachesIIR", -- [IIR_General_PassBlob]
    [0x2550C99A] = "GuildUpdateIIR_c", -- [IIR_General_PassBlob]
    [0x9062D559] = "TradeskillReplyIIR_c", -- [IIR_General_PassBlob]
    [0x06B9CD94] = "TradeskillRequestIIR_c", -- [IIR_General_PassBlob]
    [0x97E02314] = "QuestIIR_c", -- [IIR_Quests_&_Journal]
    [0x66270B7D] = "ASEvalCommand", -- [Scaleform_GUI_ActionScript]
    [0x22B04653] = "ASMemberProxyBase", -- [Scaleform_GUI_ActionScript]
    [0x490E1DFC] = "MessageBoxScriptCommand", -- [Scry_ScriptCommand]
}

local passblob_proto_types = {
    [0x16294E79] = "ProtoGameCodeDynelIIR",
    [0x2A8A1B49] = "ProtoMoveInventoryItemIIR",
    [0x4A6E5C8F] = "ProtoNPCInCombatUpdateIIR",
    [0x663F2472] = "JournalUpdateIIRProto",
    [0x66AEDD50] = "ProtoSimpleDynelIIR",
    [0x72491DE9] = "ProtoDeleteItemIIR",
    [0x737A6DF9] = "ProtoFullCharacterIIR",
    [0x828E35F0] = "ProtoCoreCharacterIIR",
    [0x84534D3E] = "ProtoNPCMapIndicatorIIR",
    [0xA36D3B74] = "ProtoScryScriptIIR",
    [0xB4D46A38] = "QuestRewardUpdateIIRProto",
    [0xBD9CE76F] = "ModifyShieldIIRProto",
    [0xBE8FA878] = "ProtoFullCharacterIIR",
    [0xC5B50562] = "ProtoItemStatUpdateIIR",
    [0xE104FC6D] = "AttackResultIIRProto",
    [0xF096251E] = "ProtoLootBagIIR",
    [0xF331274B] = "LootAddItemsIIRProto",
}

-- Spell id -> name, filled at start-up from the spell-names file (LDB 50210). The 19 entries embedded here before were
-- removed: none matched the game text of its id (HISTORY.md lines 1348-1349)
local ldb_strings = {
}

-- Entity instance -> display name. Personal entries (your own characters) go in tsw_local_entities.lua next to this
-- file (not in the repo): a data-only Lua file returning { [0x<instance>] = "Name", ... }. Loaded further below.
local known_entities = {
}

local function get_script_dir()
    if debug and debug.getinfo then
        local src = debug.getinfo(1, "S").source
        if src and src:sub(1, 1) == "@" then
            local full = src:sub(2)
            local dir = full:match("^(.*[/\\])")
            if dir then return dir end
        end
    end
    return nil
end

local function open_data_file(filename)
    local candidates = { filename }
    local script_dir = get_script_dir()
    if script_dir then
        table.insert(candidates, script_dir .. filename)
    end
    -- Explicit Scoop Wireshark Data/plugins path
    if os and os.getenv and os.getenv("USERPROFILE") then
        table.insert(candidates, os.getenv("USERPROFILE") .. "\\scoop\\apps\\wireshark\\current\\Data\\plugins\\" .. filename)
    end
    if Dir then
        if Dir.personal_plugins_path then
            table.insert(candidates, Dir.personal_plugins_path() .. "/" .. filename)
            table.insert(candidates, Dir.personal_plugins_path() .. "\\" .. filename)
        end
        if Dir.global_plugins_path then
            table.insert(candidates, Dir.global_plugins_path() .. "/" .. filename)
            table.insert(candidates, Dir.global_plugins_path() .. "\\" .. filename)
        end
        if Dir.personal_config_path then
            table.insert(candidates, Dir.personal_config_path() .. "/" .. filename)
            table.insert(candidates, Dir.personal_config_path() .. "\\" .. filename)
        end
    end
    for _, path in ipairs(candidates) do
        local f = io.open(path, "r")
        if f then return f, path end
    end
    return nil, nil
end

local function load_ldb_strings(filepath)
    local f, resolved_path = open_data_file(filepath or "tsw_spell_names.tsv")
    if not f then return 0 end
    local count = 0
    for line in f:lines() do
        line = line:gsub("\r$", "")
        local id_str, col2, col3 = line:match("^(%d+)\t([^\t]+)\t?(.*)$")
        if id_str then
            local id = tonumber(id_str)
            local text = (col3 and col3 ~= "") and (col3 .. " [Cat " .. col2 .. "]") or col2
            if id and text and text ~= "" then
                if ldb_strings[id] and not ldb_strings[id]:find(text, 1, true) then
                    ldb_strings[id] = ldb_strings[id] .. " / " .. text
                else
                    ldb_strings[id] = text
                end
                count = count + 1
            end
        end
    end
    f:close()
    return count, resolved_path
end

local function load_bctgroup_csv(filepath)
    local f = open_data_file(filepath or "tsw_bctgroup_actions.csv")
    if not f then return 0 end
    local count = 0
    for line in f:lines() do
        line = line:gsub("\r$", "")
        local id_str, act_name, grp_name, disp_lbl = line:match("^(%d+),([^,]*),([^,]*),([^,]*),")
        if id_str then
            local id = tonumber(id_str)
            if id then
                bctgroup_actions[id] = (disp_lbl and disp_lbl ~= "") and disp_lbl or (act_name .. " [" .. grp_name .. "]")
                count = count + 1
            end
        end
    end
    f:close()
    return count
end

local function load_passblob_csv(filepath)
    local f = open_data_file(filepath or "tsw_passblob_opcodes.csv")
    if not f then return 0 end
    local count = 0
    for line in f:lines() do
        line = line:gsub("\r$", "")
        local cname, op_hex = line:match("^%d+,[^,]*,([^,]+),[^,]*,(0x[0-9A-Fa-f]+)")
        if cname and op_hex then
            local op = tonumber(op_hex)
            if op then
                passblob_classes[op] = cname
                count = count + 1
            end
        end
    end
    f:close()
    return count
end

load_bctgroup_csv("tsw_bctgroup_actions.csv")
load_passblob_csv("tsw_passblob_opcodes.csv")

-- Optional local entity names (personal; kept out of the repo): tsw_local_entities.lua returns {[instance] = "name"}
do
    local f = open_data_file("tsw_local_entities.lua")
    if f then
        local src = f:read("*a")
        f:close()
        local chunk = load(src, "=tsw_local_entities.lua", "t", {})
        if chunk then
            local ok, t = pcall(chunk)
            if ok and type(t) == "table" then
                for k, v in pairs(t) do known_entities[k] = v end
            end
        end
    end
end

-- Decoded PassBlob contents (sidecar written by tools/wireshark/make_decoded_sidecar.py).
-- Keyed by "<length>:<crc32 hex>" of the PassBlob argument buffer; loaded in an empty environment (data only).
local tsw_decoded = {}
local tsw_decoded_count = 0
do
    local f, path = open_data_file("tsw_decoded.lua")
    if f then
        local src = f:read("*a")
        f:close()
        local chunk = load(src, "=tsw_decoded.lua", "t", {})
        if chunk then
            local ok, t = pcall(chunk)
            if ok and type(t) == "table" then
                tsw_decoded = t
                for _ in pairs(t) do tsw_decoded_count = tsw_decoded_count + 1 end
            end
        end
    end
end
load_ldb_strings("tsw_spell_names.tsv")

local f_tcp_seq       = Field.new("tcp.seq")
local f_tcp_srcport   = Field.new("tcp.srcport")
local f_tcp_dstport   = Field.new("tcp.dstport")
local f_tcp_stream    = Field.new("tcp.stream")
local zlib_streams    = {}
local chat_midstream  = {}   -- keys of chat streams whose first segment is no zlib header (begun before the capture)

-- Direction from the ports: the TSW servers listen on 6990-7600 (the range this dissector is registered on)
local function direction_of(pinfo)
    local sp = f_tcp_srcport() and f_tcp_srcport().value or pinfo.src_port
    return (sp >= 6990 and sp <= 7600) and "[S->C]" or "[C->S]"
end

-- Keyed by TCP stream index and direction, so a client port reused by a later connection starts fresh
local function get_stream_key(pinfo)
    local sp = f_tcp_srcport() and tostring(f_tcp_srcport().value) or tostring(pinfo.src_port)
    local dp = f_tcp_dstport() and tostring(f_tcp_dstport().value) or tostring(pinfo.dst_port)
    local stream = f_tcp_stream() and tostring(f_tcp_stream().value) or "?"
    return stream .. "|" .. tostring(pinfo.src) .. ":" .. sp .. "->" .. tostring(pinfo.dst) .. ":" .. dp
end



local function feed_and_decompress_zlib(stream_key, seq_num, chunk_bytes, pinfo, tree_node)

    local st = zlib_streams[stream_key]

    if not st then return false end

 

    local pkt_num   = pinfo.number

    local chunk_len = chunk_bytes:len()

 

    -- Fast path: if this packet was already decompressed on Pass 1, return the cached uncompressed slice immediately in O(1)!

    if st.pkt_cache and st.pkt_cache[pkt_num] then

        local cached = st.pkt_cache[pkt_num]

        if cached == "EMPTY" then

            pinfo.cols.info = string.format("%s TSW Zlib Chunk (%d comp bytes, awaiting frame completion)", direction_of(pinfo), chunk_len)

            return true, nil, st

        end

        local slice_tvb = cached:tvb("TSW Zlib Frame Slice")

        pinfo.cols.info = string.format("%s TSW Stateful Zlib (%d comp -> %d avail bytes)", direction_of(pinfo), chunk_len, slice_tvb:len())

        return true, slice_tvb, st

    end

 

    if not st.pkt_cache then st.pkt_cache = {} end

    if not st.hex_chunks then st.hex_chunks = {} end

 

    -- after a missing segment the cumulative stream cannot be inflated any more: say so instead of failing silently
    if st.gap then
        if tree_node then tree_node:add_proto_expert_info(ef_zlib_gap) end
        return false
    end

    if not st.pkt_offset[pkt_num] then

        if st.next_seq and seq_num > st.next_seq then

            st.gap = true

            if tree_node then tree_node:add_proto_expert_info(ef_zlib_gap) end

            return false

        elseif not st.next_seq or seq_num == st.next_seq then

            st.pkt_offset[pkt_num] = true

            -- Use native C :tohex() on just this packet's chunk instead of Lua :gsub() on the whole stream

            table.insert(st.hex_chunks, chunk_bytes:tohex())

            st.next_seq = seq_num + chunk_len

        else

            return false

        end

    end

 

    local prefix_ba  = ByteArray.new(table.concat(st.hex_chunks))

    local prefix_tvb = prefix_ba:tvb("Zlib Cumulative Stream")

 

    local ok, full_decomp = pcall_expert(tree_node, "stateful zlib inflate",
        function() return prefix_tvb():uncompress_zlib("TSW Decompressed Stream") end)

    if not ok or not full_decomp then return false end

 

    local total_uncomp = full_decomp:len()

    local frame_start  = st.pkt_frame_start[pkt_num]

    if not frame_start then

        frame_start = st.parsed_uncomp_off or 0

        st.pkt_frame_start[pkt_num] = frame_start

    end

 

    local avail_len = total_uncomp - frame_start

    if avail_len <= 0 then

        st.pkt_cache[pkt_num] = "EMPTY"

        pinfo.cols.info = string.format("%s TSW Zlib Chunk (%d comp bytes, awaiting frame completion)", direction_of(pinfo), chunk_len)

        return true, nil, st

    end

 

    -- Cache only this packet's uncompressed ByteArray so clicking packets in Wireshark GUI is instant (0ms)!

    local slice_ba  = full_decomp(frame_start, avail_len):bytes()

    st.pkt_cache[pkt_num] = slice_ba

    local slice_tvb = slice_ba:tvb("TSW Zlib Frame Slice")

    pinfo.cols.info = string.format("%s TSW Stateful Zlib (%d comp -> %d avail bytes)", direction_of(pinfo), chunk_len, avail_len)

    return true, slice_tvb, st

end


 


local loaded_paths = { bct = "tsw_bctgroup_actions.csv", pb = "tsw_passblob_opcodes.csv", ldb = "tsw_spell_names.tsv" }

 

function tsw_proto.init()

    zlib_streams = {}
    chat_midstream = {}

    if tsw_proto.prefs.bct_csv_path ~= loaded_paths.bct then

        load_bctgroup_csv(tsw_proto.prefs.bct_csv_path)

        loaded_paths.bct = tsw_proto.prefs.bct_csv_path

    end

    if tsw_proto.prefs.pb_csv_path ~= loaded_paths.pb then

        load_passblob_csv(tsw_proto.prefs.pb_csv_path)

        loaded_paths.pb = tsw_proto.prefs.pb_csv_path

    end

    if tsw_proto.prefs.ldb_tsv_path ~= loaded_paths.ldb then

        for spell_id in pairs(ldb_strings) do ldb_strings[spell_id] = nil end   -- a new file replaces the old names

        load_ldb_strings(tsw_proto.prefs.ldb_tsv_path)

        loaded_paths.ldb = tsw_proto.prefs.ldb_tsv_path

    end

end


-- ============================================================================
-- 4. Wire-Type-Aware Protobuf Varint & Tag Scanner
-- ============================================================================
local function read_varint(tvb, offset, max_offset)
    local limit = max_offset or tvb:len()
    local val = 0
    local mult = 1
    local count = 0
    while (offset + count) < limit and count < 10 do
        local b = tvb(offset + count, 1):uint()
        val = val + (b % 128) * mult
        count = count + 1
        if b < 128 then
            return val, count
        end
        mult = mult * 128
    end
    return nil, 0
end

local function skip_proto_field(tvb, offset, limit, wire_type)
    if wire_type == 0 then
        local _, n = read_varint(tvb, offset, limit)
        if n == 0 then return limit end
        return offset + n
    elseif wire_type == 1 then
        return offset + 8
    elseif wire_type == 2 then
        local len, n = read_varint(tvb, offset, limit)
        if not len or n == 0 then return limit end
        return offset + n + len
    elseif wire_type == 5 then
        return offset + 4
    else
        return limit
    end
end

local function parse_endpoint_or_id32(tvb, offset, length)
    local limit = offset + length
    local pos = offset
    local ep_type, ep_inst = nil, nil
    while pos < limit do
        local tag, n = read_varint(tvb, pos, limit)
        if not tag or n == 0 then break end
        pos = pos + n
        local field_num = math.floor(tag / 8)
        local wire_type = tag % 8
        if field_num == 1 and wire_type == 5 and (pos + 4) <= limit then
            ep_type = tvb(pos, 4):le_uint()
            pos = pos + 4
        elseif field_num == 1 and wire_type == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            ep_type = v
            pos = pos + vn
        elseif field_num == 2 and wire_type == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            ep_inst = v
            pos = pos + vn
        else
            pos = skip_proto_field(tvb, pos, limit, wire_type)
        end
    end
    return ep_type, ep_inst
end

local function parse_rpc_header(tvb, offset, length)
    local limit = offset + length
    local pos = offset
    local info = { method_instance = nil }
    while pos < limit do
        local tag, n = read_varint(tvb, pos, limit)
        if not tag or n == 0 then break end
        pos = pos + n
        local field_num = math.floor(tag / 8)
        local wire_type = tag % 8
        if (field_num == 1 or field_num == 2) and wire_type == 2 then
            local sub_len, sn = read_varint(tvb, pos, limit)
            if not sub_len or sn == 0 or (pos + sn + sub_len) > limit then break end
            pos = pos + sn
            local t, inst = parse_endpoint_or_id32(tvb, pos, sub_len)
            -- Field 1 is the TARGET (destination) endpoint, field 2 the caller: confirmed by the
            -- login capture (client InitiateAuthentication is addressed to the Universe endpoint in field 1).
            if field_num == 1 then
                info.endp_type, info.endp_inst = t, inst
            else
                info.caller_type, info.caller_inst = t, inst
            end
            pos = pos + sub_len
        elseif field_num == 4 and wire_type == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            info.method_instance = v
            pos = pos + vn
        else
            pos = skip_proto_field(tvb, pos, limit, wire_type)
        end
    end
    return info
end

local function parse_command_message(tvb, offset, length)
    local limit = offset + length
    local pos = offset
    local cmd = {}
    while pos < limit do
        local tag, n = read_varint(tvb, pos, limit)
        if not tag or n == 0 then break end
        pos = pos + n
        local field_num = math.floor(tag / 8)
        local wire_type = tag % 8
        if wire_type == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            if not v or vn == 0 then break end
            pos = pos + vn
            if field_num == 1 then cmd.bcc_action_id = v
            elseif field_num == 2 then cmd.cq_client_id = v
            elseif field_num == 3 then cmd.cq_server_id = v
            elseif field_num == 4 then cmd.anim_random = v
            elseif field_num == 5 then cmd.flags = v
            elseif field_num == 6 then cmd.execution_status = v
            elseif field_num == 7 then cmd.combo_id = v
            elseif field_num == 11 then cmd.recharge_time = v
            elseif field_num == 12 then cmd.activation_time = v
            end
        elseif field_num == 10 and wire_type == 2 then
            local sub_len, sn = read_varint(tvb, pos, limit)
            if not sub_len or sn == 0 or (pos + sn + sub_len) > limit then break end
            pos = pos + sn
            cmd.target_type, cmd.target_inst = parse_endpoint_or_id32(tvb, pos, sub_len)
            pos = pos + sub_len
        else
            pos = skip_proto_field(tvb, pos, limit, wire_type)
        end
    end
    return cmd
end

-- ============================================================================
-- 5. Nested Spell ID Varint Scanner for AttackResultIIR & ModifyShieldIIR
-- ============================================================================
local function scan_attack_result_proto(tvb, offset, length)
    local results = { spell_ids = {}, damages = {} }
    local limit = offset + length

    local function scan_redirect_entry(p, lim)
        while p < lim do
            local tag, n = read_varint(tvb, p, lim)
            if not tag or n == 0 then break end
            p = p + n
            local fn, wt = math.floor(tag / 8), tag % 8
            if (fn == 5 or fn == 9) and wt == 0 then
                local v, vn = read_varint(tvb, p, lim)
                if v and v > 0 then table.insert(results.spell_ids, { id = v, source = "RedirectDamageEntry.field_" .. fn }) end
                p = p + vn
            else
                p = skip_proto_field(tvb, p, lim, wt)
            end
        end
    end

    local function scan_aegis_damage(p, lim)
        while p < lim do
            local tag, n = read_varint(tvb, p, lim)
            if not tag or n == 0 then break end
            p = p + n
            local fn, wt = math.floor(tag / 8), tag % 8
            if fn == 4 and wt == 0 then
                local v, vn = read_varint(tvb, p, lim)
                if v and v > 0 then table.insert(results.spell_ids, { id = v, source = "AegisDamage.aegis_ability" }) end
                p = p + vn
            else
                p = skip_proto_field(tvb, p, lim, wt)
            end
        end
    end

    local function scan_attack_result_sub(p, lim)
        while p < lim do
            local tag, n = read_varint(tvb, p, lim)
            if not tag or n == 0 then break end
            p = p + n
            local fn, wt = math.floor(tag / 8), tag % 8
            if fn == 1 and wt == 5 and (p + 4) <= lim then
                table.insert(results.damages, tvb(p, 4):le_float())
                p = p + 4
            elseif fn == 8 and wt == 2 then
                local slen, sn = read_varint(tvb, p, lim)
                if not slen or sn == 0 or (p + sn + slen) > lim then break end
                p = p + sn
                scan_redirect_entry(p, p + slen)
                p = p + slen
            elseif fn == 10 and wt == 2 then
                local slen, sn = read_varint(tvb, p, lim)
                if not slen or sn == 0 or (p + sn + slen) > lim then break end
                p = p + sn
                scan_aegis_damage(p, p + slen)
                p = p + slen
            else
                p = skip_proto_field(tvb, p, lim, wt)
            end
        end
    end

    local function scan_attack_entry(p, lim)
        while p < lim do
            local tag, n = read_varint(tvb, p, lim)
            if not tag or n == 0 then break end
            p = p + n
            local fn, wt = math.floor(tag / 8), tag % 8
            if fn == 3 and wt == 2 then
                local slen, sn = read_varint(tvb, p, lim)
                if not slen or sn == 0 or (p + sn + slen) > lim then break end
                p = p + sn
                scan_attack_result_sub(p, p + slen)
                p = p + slen
            elseif fn == 4 and wt == 0 then
                local v, vn = read_varint(tvb, p, lim)
                if v and v > 0 then table.insert(results.spell_ids, { id = v, source = "AttackResultEntry.template_id" }) end
                p = p + vn
            else
                p = skip_proto_field(tvb, p, lim, wt)
            end
        end
    end

    local pos = offset
    while pos < limit do
        local tag, n = read_varint(tvb, pos, limit)
        if not tag or n == 0 then break end
        pos = pos + n
        local fn, wt = math.floor(tag / 8), tag % 8
        if fn == 1 and wt == 2 then
            local slen, sn = read_varint(tvb, pos, limit)
            if not slen or sn == 0 or (pos + sn + slen) > limit then break end
            pos = pos + sn
            scan_attack_entry(pos, pos + slen)
            pos = pos + slen
        else
            pos = skip_proto_field(tvb, pos, limit, wt)
        end
    end
    return results
end

local function scan_modify_shield_proto(tvb, offset, length)
    local results = { spell_ids = {}, modify_result = nil, shield_type = nil }
    local limit = offset + length
    local pos = offset
    while pos < limit do
        local tag, n = read_varint(tvb, pos, limit)
        if not tag or n == 0 then break end
        pos = pos + n
        local fn, wt = math.floor(tag / 8), tag % 8
        if fn == 3 and wt == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            results.shield_type = v
            pos = pos + vn
        elseif fn == 4 and wt == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            if v then
                if v >= 2147483648 then v = v - 4294967296 end
                results.modify_result = v
            end
            pos = pos + vn
        elseif fn == 5 and wt == 0 then
            local v, vn = read_varint(tvb, pos, limit)
            if v and v > 0 then
                table.insert(results.spell_ids, { id = v, source = "ModifyShieldIIRProto.spell_template" })
            end
            pos = pos + vn
        else
            pos = skip_proto_field(tvb, pos, limit, wt)
        end
    end
    return results
end

-- ============================================================================
-- 6. Layer 2 PassBlob & Layer 1 Frame Dissection
-- ============================================================================
local function format_entity(etype, einst)
    if not etype or not einst then return "Unknown" end
    local name = known_entities[einst]
    if name then
        return string.format("%d:0x%08X (%s)", etype, einst, name)
    end
    return string.format("%d:0x%08X (%d)", etype, einst, einst)
end

local last_decoded_summary = nil   -- set by dissect_passblob_inner when the sidecar has this PassBlob

local function dissect_passblob_inner(payload_tvb, pinfo, payload_tree, direction_str)
    local plen = payload_tvb:len()
    if plen < 16 then return end

    local pb_len         = payload_tvb(0, 4):uint()
    local pb_opcode      = payload_tvb(4, 4):uint()
    local pb_target_type = payload_tvb(8, 4):uint()
    local pb_target_inst = payload_tvb(12, 4):uint()

    local class_name = passblob_classes[pb_opcode] or "UnknownPassBlob"
    local pb_tree = payload_tree:add(
        tsw_proto,
        payload_tvb(),
        string.format("Layer 2 PassBlob: %s (0x%08X) -> %s", class_name, pb_opcode, format_entity(pb_target_type, pb_target_inst))
    )

    local len_item = pb_tree:add(f_pb_len, payload_tvb(0, 4))
    if pb_len == (plen - 4) then
        len_item:append_text(" [Valid: payload_len - 4]")
    end
    local op_item = pb_tree:add(f_pb_opcode, payload_tvb(4, 4))
    op_item:append_text(" (" .. class_name .. ")")
    pb_tree:add(f_pb_class, class_name):set_generated()
    pb_tree:add(f_pb_target_type, payload_tvb(8, 4))
    local inst_item = pb_tree:add(f_pb_target_inst, payload_tvb(12, 4))
    if known_entities[pb_target_inst] then
        inst_item:append_text(" (" .. known_entities[pb_target_inst] .. ")")
    end

    -- Decoded contents from the sidecar (tsw_decoders.py output), if this PassBlob is in it
    if tsw_decoded_count > 0 then
        local key = string.format("%d:%08x", plen, compute_crc32_tvb(payload_tvb, 0, plen))
        local d = tsw_decoded[key]
        if d then
            local function add_node(parent, n)
                local item = parent:add(payload_tvb(), n[1])
                item:set_generated()
                if n[2] then
                    for _, child in ipairs(n[2]) do add_node(item, child) end
                end
            end
            local dec = pb_tree:add(payload_tvb(), "Decoded: " .. (d.c or "") .. ((d.s and d.s ~= "") and (" - " .. d.s) or ""))
            dec:set_generated()
            if d.t and d.t[2] then
                for _, child in ipairs(d.t[2]) do add_node(dec, child) end
            end
            if d.s and d.s ~= "" then last_decoded_summary = d.s end
        end
    end

    local proto_dissector = Dissector.get("protobuf")

    -- Case A: BehaviorControlCenterIIR_c (0x642CD3D6) Special Binary Layout
    if pb_opcode == 0x642CD3D6 then
        if plen < 26 then return end
        pb_tree:add(f_pb_flag,      payload_tvb(16, 1))
        pb_tree:add(f_bcc_phase,    payload_tvb(17, 1))
        pb_tree:add(f_bcc_subcmd,   payload_tvb(18, 4))
        local n_len = payload_tvb(22, 4):uint()
        pb_tree:add(f_bcc_protolen, payload_tvb(22, 4))

        local phase_val  = payload_tvb(17, 1):uint()
        local subcmd_val = payload_tvb(18, 4):uint()
        local phase_str  = (phase_val == 0x04 and "Start") or (phase_val == 0x0A and "Hit") or (phase_val == 0x07 and "End") or string.format("0x%02X", phase_val)
        local subcmd_str = (subcmd_val == 4 and "Cast") or (subcmd_val == 7 and "Anim") or tostring(subcmd_val)

        local summary_parts = { string.format("BCC [%s/%s]", phase_str, subcmd_str) }

        if n_len > 0 and plen >= (26 + n_len) then
            local cmd_tvb = payload_tvb(26, n_len)
            local cmd_tree = pb_tree:add(cmd_tvb, string.format("CommandMessage.proto (%d bytes)", n_len))
            local cmd_info = parse_command_message(cmd_tvb, 0, n_len)

            if cmd_info.bcc_action_id then
                local act_id = cmd_info.bcc_action_id
                local act_name = bctgroup_actions[act_id] or "Unknown_BCT_Action"   -- no spell-name fallback
                local act_item = cmd_tree:add(f_bcc_action_id, act_id)
                act_item:set_generated()
                act_item:append_text(" -> " .. act_name)
                cmd_tree:add(f_bcc_action_name, act_name):set_generated()
                table.insert(summary_parts, string.format("Action=%d (%s)", act_id, act_name))
            end
            if cmd_info.cq_client_id then cmd_tree:add(f_bcc_cq_client, cmd_info.cq_client_id):set_generated() end
            if cmd_info.cq_server_id then cmd_tree:add(f_bcc_cq_server, cmd_info.cq_server_id):set_generated() end
            if cmd_info.target_type and cmd_info.target_inst then
                cmd_tree:add(f_bcc_target, format_entity(cmd_info.target_type, cmd_info.target_inst)):set_generated()
            end

            if proto_dissector then
                pinfo.private["pb_msg_type"] = "message,CommandMessage"
                pcall_expert(cmd_tree, "protobuf CommandMessage",
                    function() proto_dissector:call(cmd_tvb:tvb(), pinfo, cmd_tree) end)
                pinfo.cols.protocol = "TSW"
            end
        end

        local spell_off = 26 + n_len + 4
        if plen >= (26 + n_len + 4) then
            pb_tree:add(f_bcc_pad, payload_tvb(26 + n_len, 4))
        end
        if plen >= (spell_off + 4) then
            local spell_id = payload_tvb(spell_off, 4):uint()
            local sp_item = pb_tree:add(f_bcc_spell_id, payload_tvb(spell_off, 4))
            local sp_name = ldb_strings[spell_id]
            if sp_name then
                sp_item:append_text(" -> " .. sp_name)
                pb_tree:add(f_bcc_spell_name, sp_name):set_generated()
                table.insert(summary_parts, string.format("Spell=%d (%s)", spell_id, sp_name))
            elseif spell_id > 0 then
                table.insert(summary_parts, string.format("SpellID=%d", spell_id))
            end
        end

        pinfo.cols.info = direction_str .. " " .. table.concat(summary_parts, " | ")
        return
    end

    

-- Case B: Standard & Chained Inheritance Proto-Wrapped PassBlobs

    local passblob_chain_schemas = {

        [0xF096251E] = { "ProtoSimpleDynelIIR", "ProtoGameCodeDynelIIR", "ProtoLootBagIIR" },

        [0x16294E79] = { "ProtoSimpleDynelIIR", "ProtoGameCodeDynelIIR" },

        [0x828E35F0] = { "ProtoSimpleDynelIIR", "ProtoGameCodeDynelIIR", "ProtoCoreCharacterIIR" },

        [0x737A6DF9] = { "ProtoSimpleDynelIIR", "ProtoGameCodeDynelIIR", "ProtoCoreCharacterIIR", "ProtoFullCharacterIIR" },

        [0xBE8FA878] = { "ProtoSimpleDynelIIR", "ProtoGameCodeDynelIIR", "ProtoCoreCharacterIIR", "ProtoFullCharacterIIR" },

    }

 

    -- Wire-format validator: ensures a slice is 100% valid Protobuf before calling Wireshark's protobuf dissector

    local function is_valid_protobuf_slice(tvb_buf, start_off, slice_len)

        if slice_len <= 0 or (start_off + slice_len) > tvb_buf:len() then return false end

        local p = start_off

        local lim = start_off + slice_len

        while p < lim do

            local tag, tn = read_varint(tvb_buf, p, lim)

            if not tag or tn == 0 then return false end

            p = p + tn

            local fn = math.floor(tag / 8)

            local wt = tag % 8

            if fn <= 0 or fn > 50000 then return false end

            if wt == 0 then

                local _, vn = read_varint(tvb_buf, p, lim)

                if vn == 0 then return false end

                p = p + vn

            elseif wt == 1 then

                if (p + 8) > lim then return false end

                p = p + 8

            elseif wt == 2 then

                local slen, sn = read_varint(tvb_buf, p, lim)

                if not slen or sn == 0 or (p + sn + slen) > lim then return false end

                p = p + sn + slen

            elseif wt == 5 then

                if (p + 4) > lim then return false end

                p = p + 4

            else

                return false

            end

        end

        return p == lim

    end

 

    if plen >= 21 then

        local pos = 16

        local info_extra = {}

        local blocks = {}

 

        -- Scan from offset 16 to plen, stepping across C++ binary fields between [1B flag][4B len][Proto] blocks

        while (pos + 5) <= plen do

            local flg = payload_tvb(pos, 1):uint()

            local ilen = payload_tvb(pos + 1, 4):uint()

            if (pos == 16 or flg <= 0x03) and ilen >= 2 and (pos + 5 + ilen) <= plen and is_valid_protobuf_slice(payload_tvb, pos + 5, ilen) then

                table.insert(blocks, { flag_off = pos, len_off = pos + 1, data_off = pos + 5, len = ilen, flag = flg })

                pos = pos + 5 + ilen

            else

                pos = pos + 1

            end

        end

 

        if #blocks > 0 then

            local chain = passblob_chain_schemas[pb_opcode]

            local prev_end = 16

            for idx, b in ipairs(blocks) do

                if b.flag_off > prev_end then

                    local gap_len = b.flag_off - prev_end

                    pb_tree:add(payload_tvb(prev_end, gap_len), string.format("C++ Base Class Binary Fields (%d bytes)", gap_len))

                end

 

                pb_tree:add(f_pb_flag, payload_tvb(b.flag_off, 1))

                pb_tree:add(f_pb_inner_len, payload_tvb(b.len_off, 4))

 

                local inner_tvb = payload_tvb(b.data_off, b.len)

                local proto_name = nil

                if chain then

                    -- Always use chain[idx] in order (Block #1 = ProtoSimpleDynelIIR, etc.)

                    proto_name = chain[idx]

                elseif idx == 1 then

                    proto_name = passblob_proto_types[pb_opcode]

                end

 

                local label_name = proto_name or string.format("%s_SubBlock%d", class_name, idx)

                local inner_tree = pb_tree:add(inner_tvb, string.format("Block #%d: %s (%d bytes)", idx, label_name, b.len))

 

                if pb_opcode == 0xE104FC6D then

                    local scan = scan_attack_result_proto(inner_tvb, 0, b.len)

                    for _, entry in ipairs(scan.spell_ids) do

                        local sname = ldb_strings[entry.id] or "(no name in LDB 50210)"

                        local it = inner_tree:add(f_scan_spell_id, entry.id)

                        it:set_generated()

                        it:append_text(string.format(" [%s] -> %s", entry.source, sname))

                        inner_tree:add(f_scan_spell_name, sname):set_generated()

                        table.insert(info_extra, string.format("Spell=%d (%s)", entry.id, sname))

                    end

                    for _, dmg in ipairs(scan.damages) do

                        inner_tree:add(f_scan_damage, dmg):set_generated()

                    end

                elseif pb_opcode == 0xBD9CE76F then

                    local scan = scan_modify_shield_proto(inner_tvb, 0, b.len)

                    if scan.modify_result then

                        inner_tree:add(f_scan_shield_mod, scan.modify_result):set_generated()

                    end

                    for _, entry in ipairs(scan.spell_ids) do

                        local sname = ldb_strings[entry.id] or "(no name in LDB 50210)"

                        local it = inner_tree:add(f_scan_spell_id, entry.id)

                        it:set_generated()

                        it:append_text(string.format(" [%s] -> %s", entry.source, sname))

                        inner_tree:add(f_scan_spell_name, sname):set_generated()

                        table.insert(info_extra, string.format("ShieldSpell=%d (%s)", entry.id, sname))

                    end

                end

 

                if proto_dissector then

                    if proto_name and not chain then

                        pinfo.private["pb_msg_type"] = "message," .. proto_name

                    else

                        -- Use wire-tag mode for chained base blocks whose nested submessages have fixed32 floats

                        pinfo.private["pb_msg_type"] = ""

                    end

                    pcall_expert(inner_tree, "protobuf PassBlob inner message",
                        function() proto_dissector:call(inner_tvb:tvb(), pinfo, inner_tree) end)

                    pinfo.cols.protocol = "TSW"

                end

 

                prev_end = b.data_off + b.len

            end

 

            if prev_end < plen then

                local rem_len = plen - prev_end

                pb_tree:add(payload_tvb(prev_end, rem_len), string.format("Trailing Binary / C++ Fields (%d bytes)", rem_len))

            end

 

            if #info_extra > 0 then

                pinfo.cols.info = string.format("%s PassBlob: %s (0x%08X) | %s", direction_str, class_name, pb_opcode, table.concat(info_extra, ", "))

            else

                pinfo.cols.info = string.format("%s PassBlob: %s (0x%08X)", direction_str, class_name, pb_opcode)

            end

            return

        end

    end

 

    pinfo.cols.info = string.format("%s PassBlob: %s (0x%08X)", direction_str, class_name, pb_opcode)

end

-- Wrapper: run the original PassBlob dissection, then append the decoded summary (if any) to the Info column,
-- after the original code has set its own text.
local function dissect_passblob(payload_tvb, pinfo, payload_tree, direction_str)
    last_decoded_summary = nil
    dissect_passblob_inner(payload_tvb, pinfo, payload_tree, direction_str)
    if last_decoded_summary then
        pinfo.cols.info:append(" | " .. last_decoded_summary)
        last_decoded_summary = nil
    end
end

local function dissect_layer1_frame
(tvb, offset, pinfo, root_tree, no_desegment)
    local rem = tvb:len() - offset
    if rem < 4 then
        -- a frame header cut at the segment end: ask TCP for one more segment (never inside an inflated zlib slice)
        if no_desegment then return 0 end
        pinfo.desegment_offset = offset
        pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
        return -1
    end

    local hdr_word = tvb(offset, 4):uint()

    -- 1. Control Packet (0x80000005)
    if hdr_word == 0x80000005 then
        if rem < 9 then
            if no_desegment then return 0 end
            pinfo.desegment_offset = offset
            pinfo.desegment_len = 9 - rem
            return -1
        end
        local ctrl_tree = root_tree:add(tsw_proto, tvb(offset, 9), "TSW Control Packet (0x80000005)")
        ctrl_tree:add(f_ctrl_header, tvb(offset, 4))
        local wire_crc = tvb(offset + 4, 4):uint()
        local crc_item = ctrl_tree:add(f_crc32, tvb(offset + 4, 4))
        local opcode   = tvb(offset + 8, 1):uint()
        ctrl_tree:add(f_ctrl_opcode, tvb(offset + 8, 1))

        if tsw_proto.prefs.verify_crc32 then
            local calc_crc = compute_crc32_tvb(tvb, offset + 8, 1)
            if calc_crc == wire_crc then
                crc_item:append_text(string.format(" [Verified IEEE 802.3 == 0x%08X]", calc_crc))
                ctrl_tree:add(f_crc32_status, "Valid"):set_generated()
            else
                crc_item:append_text(string.format(" [MISMATCH: expected 0x%08X]", calc_crc))
                crc_item:add_proto_expert_info(ef_crc_mismatch)
                ctrl_tree:add(f_crc32_status, "Mismatch"):set_generated()
            end
        end

        if opcode == 0x00 then
            pinfo.cols.info = "Control 0x80000005 [Opcode 0x00]: Enable Compression (stateful zlib from here on)"
            local skey = get_stream_key(pinfo)
            local seq_val = f_tcp_seq() and f_tcp_seq().value or 0
            if not zlib_streams[skey] then
                zlib_streams[skey] = { buf = "", next_seq = seq_val + offset + 9, pkt_offset = {}, pkt_frame_start = {}, parsed_uncomp_off = 0 }
            end
            if rem > 9 then
                local z_tvb = tvb(offset + 9, rem - 9)
                local z_hdr = z_tvb(0, math.min(2, rem - 9)):bytes():tohex()
                local z_tree = ctrl_tree:add(z_tvb, string.format("Stateful Zlib Stream Start (hdr=%s, %d bytes)", z_hdr, rem - 9))
                
local ok_z, slice_tvb, st = feed_and_decompress_zlib(skey, seq_val + offset + 9, z_tvb:bytes(), pinfo, z_tree)

                if ok_z and slice_tvb and slice_tvb:len() >= 4 then

                    local d_off = 0

                    while d_off < slice_tvb:len() do

                        local used = dissect_layer1_frame(slice_tvb, d_off, pinfo, z_tree, true)

                        if not used or used <= 0 then break end

                        d_off = d_off + used

                    end

                    if st and (st.pkt_frame_start[pinfo.number] + d_off) > (st.parsed_uncomp_off or 0) then

                        st.parsed_uncomp_off = st.pkt_frame_start[pinfo.number] + d_off

                    end

                end

                pinfo.cols.info = "Control 0x80000005 [Opcode 0x00]: Enable Compression (stateful zlib from here on)"

                return rem

            end
        elseif opcode == 0x01 then
            pinfo.cols.info = "Control 0x80000005 [Opcode 0x01]: Ping"
        elseif opcode == 0x02 then
            pinfo.cols.info = "Control 0x80000005 [Opcode 0x02]: Pong"
        end
        return 9
    end

    -- 2. Standard Layer 1 Frame
    local frame_len = hdr_word
    local total_len = 4 + frame_len

    if frame_len < 8 or frame_len > 0x00100000 then
        return 0
    end

    if rem >= 12 then
        local check_proto_len = tvb(offset + 8, 4):uint()
        if check_proto_len > frame_len - 8 or check_proto_len > 512 then
            return 0
        end
    end

    if rem < total_len then
        if no_desegment then return 0 end
        pinfo.desegment_offset = offset
        pinfo.desegment_len = total_len - rem
        return -1
    end

    local frame_tvb  = tvb(offset, total_len)
    local subtree    = root_tree:add(tsw_proto, frame_tvb, string.format("TSW Layer 1 Frame (%d bytes)", total_len))
    subtree:add(f_frame_len, frame_tvb(0, 4))

    local wire_crc   = frame_tvb(4, 4):uint()
    local crc_item   = subtree:add(f_crc32, frame_tvb(4, 4))
    if tsw_proto.prefs.verify_crc32 then
        local calc_crc = compute_crc32_tvb(frame_tvb, 8, total_len - 8)
        if calc_crc == wire_crc then
            crc_item:append_text(" [Verified IEEE 802.3]")
            subtree:add(f_crc32_status, "Valid"):set_generated()
        else
            crc_item:append_text(string.format(" [MISMATCH: calc=0x%08X]", calc_crc))
            crc_item:add_proto_expert_info(ef_crc_mismatch)
            subtree:add(f_crc32_status, "Mismatch"):set_generated()
        end
    end

    local proto_len = frame_tvb(8, 4):uint()
    subtree:add(f_proto_len, frame_tvb(8, 4))
    if (12 + proto_len) > total_len then
        return total_len
    end

    local rpc_tvb  = frame_tvb(12, proto_len)
    local rpc_tree = subtree:add(rpc_tvb, string.format("RpcHeader (Util.proto, %d bytes)", proto_len))
    local rpc_info = parse_rpc_header(rpc_tvb, 0, proto_len)

    if rpc_info.caller_type then rpc_tree:add(f_rpc_caller_type, rpc_info.caller_type):set_generated() end
    if rpc_info.caller_inst then rpc_tree:add(f_rpc_caller_inst, rpc_info.caller_inst):set_generated() end
    if rpc_info.endp_type   then rpc_tree:add(f_rpc_endp_type,   rpc_info.endp_type):set_generated() end
    if rpc_info.endp_inst   then rpc_tree:add(f_rpc_endp_inst,   rpc_info.endp_inst):set_generated() end
    if rpc_info.method_instance then
        rpc_tree:add(f_rpc_method, rpc_info.method_instance):set_generated()
    end
    -- Which interface handles the frame: the client dispatches a server frame by its CALLER (source) type
    -- (Dispatcher_t::Dispatch 0x43ae50), e.g. the tradepost server writes to the character's GameCharAgent endpoint
    -- from TradepostInterface. The catalog maps such callers to the dispatching interface; otherwise the target names it.
    local iface_key = rpc_info.endp_type
    if TSW_CATALOG and TSW_CATALOG.dispatch_key and rpc_info.caller_type and rpc_info.endp_type
       and TSW_CATALOG.endpoints[rpc_info.endp_type] and TSW_CATALOG.dispatch_key[rpc_info.caller_type]
       and not (TSW_CATALOG.rpc_is_proxy or {})[rpc_info.endp_type] then
        iface_key = TSW_CATALOG.dispatch_key[rpc_info.caller_type]
    end
    rpc_info.method_name = tsw_method_name(iface_key, rpc_info.method_instance)
    if TSW_CATALOG and iface_key and TSW_CATALOG.endpoints[iface_key] then
        rpc_tree:add(f_rpc_interface, TSW_CATALOG.endpoints[iface_key]):set_generated()
    end
    if rpc_info.method_name then
        rpc_tree:add(f_rpc_method_name, rpc_info.method_name):set_generated()
        rpc_tree:append_text(" -- " .. rpc_info.method_name)
    end

    local proto_dissector = Dissector.get("protobuf")
    if proto_dissector and proto_len > 0 then
        pinfo.private["pb_msg_type"] = "message,RpcHeader"
        pcall_expert(rpc_tree, "protobuf RpcHeader", function() proto_dissector:call(rpc_tvb:tvb(), pinfo, rpc_tree) end)
                pinfo.cols.protocol = "TSW"
    end

    local payload_off = 12 + proto_len
    local payload_len = total_len - payload_off
    local rpc_decoded_summary = nil   -- set from the sidecar when this RPC call's arguments were decoded
    if payload_len > 0 then
        local payload_tvb  = frame_tvb(payload_off, payload_len)
        local payload_tree = subtree:add(payload_tvb, string.format("Payload (%d bytes)", payload_len))

        if payload_len >= 8 and payload_tvb(0, 4):uint() == 0x494F7A31 then
            payload_tree:add(f_ioz1_magic,      payload_tvb(0, 4), "IOz1")
            local uncomp_sz = payload_tvb(4, 4):le_uint()
            payload_tree:add(f_ioz1_uncomp_len, payload_tvb(4, 4))
            pinfo.cols.info = string.format("IOz1 Compressed Buffer (%d -> %d bytes)", payload_len - 8, uncomp_sz)
            if payload_len > 8 then
                pcall_expert(payload_tree, "IOz1 inflate", function()
                    local decomp = payload_tvb(8, payload_len - 8):uncompress_zlib("IOz1 Decompressed Character State")
                    if decomp then payload_tree:add(decomp, string.format("Decompressed IOz1 Stream (%d bytes)", decomp:len())) end
                end)
            end
            return total_len
        end

        -- method 141 is GameCharAgent.Ping(uint32 i_nSequence) on GameCharAgent only; other interfaces' 141 differ
        if rpc_info.method_instance == 141 and payload_len >= 4 and rpc_info.method_name
           and rpc_info.method_name:find("^GameCharAgent%.Ping%(") then
            local seq = payload_tvb(0, 4):uint()
            payload_tree:add(f_hb_counter, payload_tvb(0, 4))
            pinfo.cols.info = string.format("%s GameCharAgent.Ping (i_nSequence=%d)", direction_of(pinfo), seq)
            return total_len
        end

        if (rpc_info.method_instance == 2 or rpc_info.method_instance == 0) and payload_len >= 16 then
            local pb_check_len = payload_tvb(0, 4):uint()
            if pb_check_len == (payload_len - 4) then
                local dir = direction_of(pinfo)
                dissect_passblob(payload_tvb, pinfo, payload_tree, dir)
                return total_len
            end
        end

        -- Decoded RPC arguments from the sidecar (tools/rpc_args.py via make_decoded_sidecar.py), key "rpc:<len>:<crc>"
        if tsw_decoded_count > 0 then
            local key = string.format("rpc:%d:%08x", payload_len, compute_crc32_tvb(payload_tvb, 0, payload_len))
            local d = tsw_decoded[key]
            if d then
                local function add_node(parent, n)
                    local item = parent:add(payload_tvb(), n[1])
                    item:set_generated()
                    if n[2] then
                        for _, child in ipairs(n[2]) do add_node(item, child) end
                    end
                end
                local dec = payload_tree:add(payload_tvb(), "Decoded: " .. (d.c or "") .. ((d.s and d.s ~= "") and (" - " .. d.s) or ""))
                dec:set_generated()
                if d.t and d.t[2] then
                    for _, child in ipairs(d.t[2]) do add_node(dec, child) end
                end
                if d.s and d.s ~= "" then rpc_decoded_summary = d.s end
            end
        end
    end

    if rpc_info.method_name then
        pinfo.cols.info = rpc_info.method_name .. (rpc_decoded_summary and (" | " .. rpc_decoded_summary) or "")
    else
        pinfo.cols.info = string.format("TSW Frame (len=%d, method_instance=%s)", frame_len, tostring(rpc_info.method_instance or "?"))
    end
    return total_len
end

local CHAT_PORT = 7001

-- Chat (port 7001): the whole direction is one zlib stream from its first byte; complete IRC lines are shown in the
-- segment that completes them, a partial line waits for the next segment (same feeding as the stateful zlib path)
local function dissect_chat(tvb, pinfo, tree, skey, from_server)
    local total_len = tvb:len()
    local dir = from_server and "[S->C]" or "[C->S]"
    pinfo.cols.protocol = "TSW-CHAT"
    local chat_tree = tree:add(tsw_proto, tvb(), string.format("TSW Chat (IRC over zlib, port %d, %d bytes)",
        CHAT_PORT, total_len))
    local seq_val = f_tcp_seq() and f_tcp_seq().value or 0
    if not zlib_streams[skey] and not chat_midstream[skey] then
        local b0 = tvb(0, 1):uint()
        local b1 = (total_len >= 2) and tvb(1, 1):uint() or 0
        if total_len >= 2 and (b0 % 16) == 8 and ((b0 * 256 + b1) % 31) == 0 then
            zlib_streams[skey] = { buf = "", next_seq = seq_val, pkt_offset = {}, pkt_frame_start = {},
                parsed_uncomp_off = 0 }
        else
            chat_midstream[skey] = true
        end
    end
    if chat_midstream[skey] then
        chat_tree:add_proto_expert_info(ef_chat_midstream)
        pinfo.cols.info = string.format("%s Chat (stream began before the capture, %d bytes)", dir, total_len)
        return
    end
    local ok_z, slice_tvb, st = feed_and_decompress_zlib(skey, seq_val, tvb:bytes(), pinfo, chat_tree)
    if not ok_z then
        pinfo.cols.info = string.format("%s Chat (%d compressed bytes, not inflated)", dir, total_len)
        return
    end
    local lines, first_command, used = 0, nil, 0
    if slice_tvb then
        local text = slice_tvb:raw()
        local pos = 1
        while true do
            local newline = text:find("\n", pos, true)
            if not newline then break end
            local line = text:sub(pos, newline - 1):gsub("\r$", "")
            if #line > 0 then
                chat_tree:add(f_chat_line, slice_tvb(pos - 1, newline - pos + 1), line)
                lines = lines + 1
                first_command = first_command or line:match("^:%S+%s+(%S+)") or line:match("^(%S+)")
            end
            pos = newline + 1
        end
        used = pos - 1
        local frame_start = st and st.pkt_frame_start[pinfo.number]
        if frame_start and (frame_start + used) > (st.parsed_uncomp_off or 0) then
            st.parsed_uncomp_off = frame_start + used
        end
    end
    if lines == 0 then
        pinfo.cols.info = string.format("%s Chat (partial line, %d compressed bytes)", dir, total_len)
    elseif lines == 1 then
        pinfo.cols.info = string.format("%s Chat: %s", dir, first_command or "?")
    else
        pinfo.cols.info = string.format("%s Chat: %s (+%d lines)", dir, first_command or "?", lines - 1)
    end
end

function tsw_proto.dissector(tvb, pinfo, tree)
    local total_len = tvb:len()
    if total_len == 0 then return end
    local skey = get_stream_key(pinfo)
    local sport = f_tcp_srcport() and f_tcp_srcport().value or pinfo.src_port
    local dport = f_tcp_dstport() and f_tcp_dstport().value or pinfo.dst_port
    if sport == CHAT_PORT or dport == CHAT_PORT then
        dissect_chat(tvb, pinfo, tree, skey, sport == CHAT_PORT)
        return
    end
    if total_len < 4 and not zlib_streams[skey] then
        -- fewer than 4 bytes: ask TCP for one more segment (a stateful zlib stream takes them below, fed per segment)
        pinfo.desegment_offset = 0
        pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
        return
    end
    pinfo.cols.protocol = "TSW"

    if total_len >= 8 and tvb(0, 4):uint() == 0x494F7A31 then
        local subtree = tree:add(tsw_proto, tvb(), "TSW IOz1 Compressed Buffer")
        subtree:add(f_ioz1_magic,      tvb(0, 4), "IOz1")
        local uncomp_sz = tvb(4, 4):le_uint()
        subtree:add(f_ioz1_uncomp_len, tvb(4, 4))
        pinfo.cols.info = string.format("IOz1 Compressed Payload (%d -> %d bytes)", total_len - 8, uncomp_sz)
        if total_len > 8 then
            pcall_expert(subtree, "IOz1 inflate", function()
                local decomp = tvb(8, total_len - 8):uncompress_zlib("IOz1 Decompressed Stream")
                if decomp then subtree:add(decomp, string.format("Decompressed IOz1 Stream (%d bytes)", decomp:len())) end
            end)
        end
        return
    end

if zlib_streams[skey] and (total_len < 4 or tvb(0, 4):uint() ~= 0x80000005) then

        local z_subtree = tree:add(tsw_proto, tvb(), string.format("TSW Stateful Zlib Segment (%d compressed bytes)", total_len))

        local seq_val = f_tcp_seq() and f_tcp_seq().value or 0

        local ok_z, slice_tvb, st = feed_and_decompress_zlib(skey, seq_val, tvb:bytes(), pinfo, z_subtree)

        if ok_z and slice_tvb and slice_tvb:len() >= 4 then

            local d_off = 0

            local infos = {}

            while d_off < slice_tvb:len() do

                local used = dissect_layer1_frame(slice_tvb, d_off, pinfo, z_subtree, true)

                if not used or used <= 0 then break end

                d_off = d_off + used

                local cur_info = tostring(pinfo.cols.info)

                if #infos == 0 or infos[#infos] ~= cur_info then

                    table.insert(infos, cur_info)

                end

            end

            if st and (st.pkt_frame_start[pinfo.number] + d_off) > (st.parsed_uncomp_off or 0) then

                st.parsed_uncomp_off = st.pkt_frame_start[pinfo.number] + d_off

            end

            if #infos > 1 then

                pinfo.cols.info = string.format("%s x%d %s", direction_of(pinfo), #infos, table.concat(infos, " || "))

            elseif #infos == 0 then

                pinfo.cols.info = string.format("%s TSW Zlib Partial Frame Segment (%d comp bytes)", direction_of(pinfo), total_len)

            end

        else

            pinfo.cols.info = string.format("%s TSW Stateful Zlib Segment (%d bytes)", direction_of(pinfo), total_len)

        end

        pinfo.cols.protocol = "TSW"

        return

    end


    local offset = 0
    local frames_parsed = 0
    local desegmenting = false   -- a frame at offset waits for more TCP data (dissect_layer1_frame returned -1)
    while offset < total_len do
        local consumed = dissect_layer1_frame(tvb, offset, pinfo, tree, false)
        if consumed == -1 then desegmenting = true end
        if not consumed or consumed <= 0 then break end
        offset = offset + consumed
        frames_parsed = frames_parsed + 1
    end

    if desegmenting then
        -- nothing to add: TCP hands the frame over again once it is complete
    elseif frames_parsed == 0 and offset == 0 then
        local sp = f_tcp_srcport() and f_tcp_srcport().value or pinfo.src_port
        local dp = f_tcp_dstport() and f_tcp_dstport().value or pinfo.dst_port
        local dir = (sp >= 6990 and sp <= 7600) and "[S->C]" or "[C->S]"
        local port_num = (sp >= 6990 and sp <= 7600) and sp or dp
        local raw_tree = tree:add(tsw_proto, tvb(), string.format("TSW Port %d Raw/Stream Payload (%d bytes)", port_num, total_len))
        raw_tree:add_proto_expert_info(ef_framing_none)
        pinfo.cols.info = string.format("%s TSW Port %d Stream Payload (%d bytes)", dir, port_num, total_len)
    elseif offset < total_len then
        local lost_tree = tree:add(tsw_proto, tvb(offset, total_len - offset),
            string.format("TSW Unparsed Bytes after the last frame (%d bytes)", total_len - offset))
        lost_tree:add_proto_expert_info(ef_framing_lost)
    end
    pinfo.cols.protocol = "TSW"
end

local tcp_port = DissectorTable.get("tcp.port")
for port = 6990, 7600 do
    tcp_port:add(port, tsw_proto)
end

-- Highlight F9 Bookmark packets (UDP port 9999)
local marker_proto = Proto("tsw_marker", "TSW Action Bookmark (F9)")
local f_marker_msg = ProtoField.string("tsw_marker.msg", "Bookmark Label")
marker_proto.fields = { f_marker_msg }

function marker_proto.dissector(buffer, pinfo, tree)
    local msg = buffer():string()
    pinfo.cols.protocol = "TSW-MARKER"
    pinfo.cols.info = msg
    local subtree = tree:add(marker_proto, buffer(), "TSW Action Bookmark: " .. msg)
    subtree:add(f_marker_msg, buffer(), msg)
end

DissectorTable.get("udp.port"):add(9999, marker_proto)

