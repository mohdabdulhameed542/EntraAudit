function Get-EALicenseSummary {
    [CmdletBinding()]
    param()

    Invoke-EACheck -Name LicenseSummary -Collect {
        $skus = @(Get-MgSubscribedSku -All -ErrorAction Stop)
        Get-EAMetric -Name 'Subscribed SKUs' -Value $skus.Count
        foreach ($sku in $skus) {
            $available = $sku.PrepaidUnits.Enabled - $sku.ConsumedUnits
            Get-EARow -Code LicenseSku -ObjectId $sku.Id -Name $sku.SkuPartNumber -Value $available -Detail "Enabled seats $($sku.PrepaidUnits.Enabled), consumed seats $($sku.ConsumedUnits), status $($sku.CapabilityStatus)."
            if ($available -lt 0) {
                Get-EARow -Code LicenseOverallocated -ObjectId $sku.Id -Name $sku.SkuPartNumber -Severity Low -Value (-$available) -Detail 'Consumed seats exceed enabled seats.'
            }
        }
    }
}

