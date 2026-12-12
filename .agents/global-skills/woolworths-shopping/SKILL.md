---
name: woolworths-shopping
description: Search Woolworths Australia, check Buy Again, and prepare the linked account's cart with the authenticated HTTP tool.
---

Call `authenticated_http` with `{"action":"list"}` to discover the
`woolworths` connection. If it is absent or the credential is unavailable,
tell the user that their agent needs a linked Woolworths account. Sign-in and
SMS verification belong in the operator's account setup. Keep credentials out
of chat.

Call the routes below with `action: request`, `connection: woolworths`, and
the indicated `method` and `path`. Pass URL parameters in `query` as strings
and POST JSON in `body`. Successful calls return `{status, body}`.

## Find products

- **Buy Again**. GET `/api/v3/ui/ProductRecommendation/ReorderItems/DAAS-QuickReorder`
  with query `{"version":"v2","includeUnavailableProducts":"true"}`.
  Search `body.QuickReorderItems` by name and pack size. Use its existing order
  and prefer suitable past purchases. Treat basket predictions separately from
  purchases and fall back to ordinary search when there is no suitable match.
- **Search**. POST `/apis/ui/Search/products` with this body. Replace the example
  search term, URL-encode it for `location`, and increment `pageNumber` as needed.

  ```json
  {
    "searchTerm": "milk",
    "pageNumber": 1,
    "pageSize": 12,
    "sortType": "TraderRelevance",
    "location": "/shop/search/products?searchTerm=milk",
    "formatObject": "{\"name\":\"milk\"}",
    "isSpecial": false,
    "isBundle": false,
    "isMobile": false,
    "filters": [],
    "groupEdmVariants": false
  }
  ```

  Read `body.Products`. A result can contain a nested `Products` array.
- **Details**. GET `/apis/ui/product/detail/{id}` with the numeric stockcode from
  search, Buy Again, or the product URL. Read `body.Product` or the product
  fields at the root.

Useful fields include `Stockcode`, `DisplayName` or `Name`, `Price`,
`PackageSize`, `Unit`, `IsInStock`, `IsAvailable`, `MinimumQuantity`,
`Increment` and `HasBeenBoughtBefore` when supplied. Compare pack sizes and
prices and clarify consequential substitutions.

## Read and update the cart

1. GET `/apis/ui/Trolley`. Read `AvailableItems`, `UnavailableItems`,
   `ConflictedItems`, and `RestrictedItems`. Items include `Stockcode` and
   `Quantity` and may wrap details in `Product`. Focus summaries on shopping
   fields. Preserve unrelated items and check the current quantity before an
   update, since other devices can edit the same account's cart.
2. POST `/api/v3/ui/trolley/update` with one item. Set the intended total
   quantity. For example, add two to an existing one by setting three. Zero
   removes the item. Use whole counts for eaches and kilograms for products
   with `Unit: KG`. Respect the product minimum and any explicit increment.

   ```json
   {
     "items": [{
       "stockcode": 123456,
       "quantity": 3,
       "source": "ProductDetail",
       "diagnostics": "0",
       "searchTerm": null,
       "evaluateRewardPoints": false,
       "offerId": null,
       "profileId": null,
       "priceLevel": null
     }]
   }
   ```

3. GET `/apis/ui/Trolley` again and verify the actual quantity. After a
   timeout or ambiguous response, read the cart before attempting another
   write. Report unavailable items and quantity adjustments.

Leave checkout, order placement and delivery changes to the user.
